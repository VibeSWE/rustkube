//! Synchronous/offline dispatch and lazy Tokio runtime execution for networked commands.

use std::borrow::Cow;
use std::cell::RefCell;
use std::future::Future;
use std::io::{self, Read as _, Write};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use kctl_cmd_core::{
    ApplyArgs, CmdError, CommandContext, CreateArgs, DeleteArgs, DiffArgs, DryRunMode, GetArgs,
    GlobalFlags, MetaArgs, PatchArgs, ReplaceArgs, VersionArgs, WaitArgs,
};
use kctl_cmd_stream::{
    AttachArgs, CpArgs, DebugArgs, ExecArgs, LogsArgs, PortForwardArgs, ProxyArgs,
};
use kctl_cmd_workloads::{
    AuthCanIArgs, AuthReconcileArgs, AuthWhoamiArgs, AutoscaleArgs, CertificateArgs, CordonArgs,
    DescribeArgs, DrainArgs, EditArgs, EventsArgs, ExplainArgs, ExposeArgs, RolloutArgs, RunArgs,
    ScaleArgs, SetArgs, TaintArgs, TopArgs, UncordonArgs,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::completion::run_complete;
use crate::parser::InvocationKind;
use crate::tty::{self, Select2, select2};
use crate::{CLIENT_VERSION, CompleteRequest, KctlError, err_cold, err_silent};

fn build_runtime() -> Result<tokio::runtime::Runtime, KctlError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| err_cold(1, format!("failed to start async runtime: {error}")))
}

fn ensure_clean_warnings(ctx: &CommandContext) -> Result<(), KctlError> {
    if ctx.warnings_as_errors() {
        ctx.check_warnings()?;
    }
    Ok(())
}

pub(crate) fn execute_invocation<W: Write, E: Write>(
    kind: &InvocationKind,
    out: &mut W,
    err: &mut E,
    kubectl_path: Option<&Path>,
) -> Result<(), KctlError> {
    match kind {
        InvocationKind::Kuberc(invocation) => crate::kuberc::run_invocation(invocation, out),
        InvocationKind::Kustomize(args) => {
            kctl_cmd_core::run_kustomize(args, out).map_err(KctlError::from)
        }
        InvocationKind::Config(args) => {
            kctl_cmd_core::run_config(args, out).map_err(KctlError::from)
        }
        InvocationKind::PluginList { name_only } => {
            crate::plugin::run_plugin_list(*name_only, out, err)
        }
        InvocationKind::Plugin { program, args } => match kubectl_path {
            Some(path) => crate::plugin::execute_plugin_with_path(program, args, path),
            None => crate::plugin::execute_plugin(program, args),
        },
        InvocationKind::Complete { argv, no_desc } => {
            let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            run_complete(
                CompleteRequest {
                    argv: &refs,
                    no_desc: *no_desc,
                },
                out,
                err,
            )
        }
        InvocationKind::Get { flags, args } => run_get(flags, args, out),
        InvocationKind::Apply { flags, args } => run_apply(flags, args, out),
        InvocationKind::Delete { flags, args } => run_delete(flags, args, out),
        InvocationKind::Patch { flags, args } => run_patch(flags, args, out),
        InvocationKind::Create { flags, args } => run_create(flags, args, out),
        InvocationKind::Replace { flags, args } => run_replace(flags, args, out),
        InvocationKind::Diff { flags, args } => run_diff(flags, args, out),
        InvocationKind::Wait { flags, args } => run_wait(flags, args, out),
        InvocationKind::Label { flags, args } => run_label(flags, args, out),
        InvocationKind::Annotate { flags, args } => run_annotate(flags, args, out),
        InvocationKind::ApiResources { flags, args } => run_api_resources(flags, args, out),
        InvocationKind::ApiVersions { flags } => run_api_versions(flags, out),
        InvocationKind::Version {
            flags,
            args,
            output,
        } => run_version_command(flags, args, output.as_deref(), out),
        InvocationKind::Describe { flags, args } => run_describe(flags, args, out),
        InvocationKind::Explain { flags, args } => run_explain(flags, args, out),
        InvocationKind::Rollout { flags, args } => run_rollout(flags, args, out),
        InvocationKind::Scale { flags, args } => run_scale(flags, args, out),
        InvocationKind::Autoscale { flags, args } => run_autoscale(flags, args, out),
        InvocationKind::Set { flags, args } => run_set(flags, args, out),
        InvocationKind::Expose { flags, args } => run_expose(flags, args, out),
        InvocationKind::Run { flags, args } => run_run(flags, args, out, err),
        InvocationKind::Top { flags, args } => run_top(flags, args, out),
        InvocationKind::Events { flags, args } => run_events(flags, args, out),
        InvocationKind::AuthCanI { flags, args } => run_auth_can_i(flags, args, out),
        InvocationKind::AuthWhoami { flags, args } => run_auth_whoami(flags, args, out),
        InvocationKind::AuthReconcile { flags, args } => run_auth_reconcile(flags, args, out),
        InvocationKind::Certificate { flags, args } => run_certificate(flags, args, out),
        InvocationKind::Cordon { flags, args } => run_cordon(flags, args, out),
        InvocationKind::Uncordon { flags, args } => run_uncordon(flags, args, out),
        InvocationKind::Drain { flags, args } => run_drain(flags, args, out),
        InvocationKind::Taint { flags, args } => run_taint(flags, args, out),
        InvocationKind::ClusterInfo { flags } => run_cluster_info(flags, out),
        InvocationKind::Edit { flags, args } => run_edit(flags, args, out),
        InvocationKind::Logs { flags, args } => run_logs(flags, args, out),
        InvocationKind::Exec { flags, args } => run_exec(flags, args, out, err),
        InvocationKind::Attach { flags, args } => run_attach(flags, args, out, err),
        InvocationKind::PortForward { flags, args } => run_port_forward(flags, args, out),
        InvocationKind::Cp { flags, args } => run_cp(flags, args, out),
        InvocationKind::Debug { flags, args } => run_debug(flags, args, out, err),
        InvocationKind::Proxy { flags, args } => run_proxy(flags, args, out),
    }
}

fn run_get<W: Write>(flags: &GlobalFlags, args: &GetArgs, out: &mut W) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        Box::pin(kctl_cmd_core::run_get(&ctx, args, out)).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_apply<W: Write>(
    flags: &GlobalFlags,
    args: &ApplyArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        Box::pin(kctl_cmd_core::run_apply(&ctx, args, out)).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_delete<W: Write>(
    flags: &GlobalFlags,
    args: &DeleteArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_core::run_delete(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_patch<W: Write>(
    flags: &GlobalFlags,
    args: &PatchArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = if args.local {
            CommandContext::offline(flags.namespace.as_deref().unwrap_or("default"))
        } else {
            CommandContext::connect(flags).await?
        };
        Box::pin(kctl_cmd_core::run_patch(&ctx, args, out)).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_create<W: Write>(
    flags: &GlobalFlags,
    args: &CreateArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        Box::pin(kctl_cmd_core::run_create(&ctx, args, out)).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_replace<W: Write>(
    flags: &GlobalFlags,
    args: &ReplaceArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        Box::pin(kctl_cmd_core::run_replace(&ctx, args, out)).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_diff<W: Write>(flags: &GlobalFlags, args: &DiffArgs, out: &mut W) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_core::run_diff(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_wait<W: Write>(flags: &GlobalFlags, args: &WaitArgs, out: &mut W) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_core::run_wait(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_label<W: Write>(flags: &GlobalFlags, args: &MetaArgs, out: &mut W) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = if args.local {
            CommandContext::offline(flags.namespace.as_deref().unwrap_or("default"))
        } else {
            CommandContext::connect(flags).await?
        };
        kctl_cmd_core::run_label(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_annotate<W: Write>(
    flags: &GlobalFlags,
    args: &MetaArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = if args.local {
            CommandContext::offline(flags.namespace.as_deref().unwrap_or("default"))
        } else {
            CommandContext::connect(flags).await?
        };
        kctl_cmd_core::run_annotate(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_api_resources<W: Write>(
    flags: &GlobalFlags,
    args: &kctl_cmd_core::ApiResourcesArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_core::run_api_resources_async(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_api_versions<W: Write>(flags: &GlobalFlags, out: &mut W) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_core::run_api_versions(&ctx, out)?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn write_client_version_text<W: Write>(output: Option<&str>, out: &mut W) -> Result<(), KctlError> {
    match output.map(str::trim) {
        None | Some("") => writeln!(
            out,
            "Client Version: v{CLIENT_VERSION}\nKustomize Version: v5.8.1"
        )
        .map_err(|error| err_cold(1, format!("write failed: {error}"))),
        Some("json") => writeln!(
            out,
            "{{\"clientVersion\":{{\"gitVersion\":\"v{CLIENT_VERSION}\",\"compiler\":\"kctl\"}}}}"
        )
        .map_err(|error| err_cold(1, format!("write failed: {error}"))),
        Some("yaml") => writeln!(
            out,
            "clientVersion:\n  gitVersion: v{CLIENT_VERSION}\n  compiler: kctl"
        )
        .map_err(|error| err_cold(1, format!("write failed: {error}"))),
        Some("name") => writeln!(out, "kctl/v{CLIENT_VERSION}")
            .map_err(|error| err_cold(1, format!("write failed: {error}"))),
        Some(other) => Err(err_cold(
            2,
            format!("unsupported version output format `{other}`"),
        )),
    }
}

fn run_version_command<W: Write>(
    flags: &GlobalFlags,
    args: &VersionArgs,
    output: Option<&str>,
    out: &mut W,
) -> Result<(), KctlError> {
    if args.client_only && output.is_none() {
        return write_client_version_text(None, out);
    }
    let mut effective = args.clone();
    if effective.output.is_none() {
        effective.output = output.map(str::to_owned);
    }
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = if effective.client_only {
            CommandContext::offline(flags.namespace.as_deref().unwrap_or("default"))
        } else {
            CommandContext::connect(flags).await?
        };
        kctl_cmd_core::run_version(&ctx, &effective, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_describe<W: Write>(
    flags: &GlobalFlags,
    args: &DescribeArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_describe(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_explain<W: Write>(
    flags: &GlobalFlags,
    args: &ExplainArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = match CommandContext::connect(flags).await {
            Ok(connected) => connected,
            Err(_) => CommandContext::offline(flags.namespace.as_deref().unwrap_or("default")),
        };
        kctl_cmd_workloads::run_explain_async(&ctx, args, out)
            .await
            .map_err(KctlError::from)?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_rollout<W: Write>(
    flags: &GlobalFlags,
    args: &RolloutArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_rollout(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_scale<W: Write>(
    flags: &GlobalFlags,
    args: &ScaleArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_scale(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_autoscale<W: Write>(
    flags: &GlobalFlags,
    args: &AutoscaleArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_autoscale(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_set<W: Write>(flags: &GlobalFlags, args: &SetArgs, out: &mut W) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = if args.local {
            CommandContext::offline(flags.namespace.as_deref().unwrap_or("default"))
        } else {
            CommandContext::connect(flags).await?
        };
        kctl_cmd_workloads::run_set(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_expose<W: Write>(
    flags: &GlobalFlags,
    args: &ExposeArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_expose(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn exit_code_result(exit_code: u8) -> Result<(), KctlError> {
    if exit_code == 0 {
        Ok(())
    } else {
        Err(err_silent(exit_code))
    }
}

async fn race_with_signal<F>(future: F, in_raw_mode: bool) -> Result<u8, KctlError>
where
    F: Future<Output = Result<u8, CmdError>>,
{
    match select2(
        Box::pin(future),
        tty::wait_for_terminate_signal(in_raw_mode),
    )
    .await
    {
        Select2::First(result) => result.map_err(KctlError::from),
        Select2::Second(code) => {
            tty::restore_global();
            Ok(code)
        }
    }
}

fn run_run<W: Write, E: Write>(
    flags: &GlobalFlags,
    args: &RunArgs,
    out: &mut W,
    err: &mut E,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    let exit_code = runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        let wants_attach = args.attach.unwrap_or(args.stdin) && args.dry_run == DryRunMode::None;
        if !wants_attach {
            kctl_cmd_workloads::run_run(&ctx, args, out).await?;
            ensure_clean_warnings(&ctx)?;
            return Ok::<u8, KctlError>(0);
        }
        Box::pin(run_run_attached(&ctx, args, out, err)).await
    })?;
    exit_code_result(exit_code)
}

async fn run_run_attached<W: Write, E: Write>(
    ctx: &CommandContext,
    args: &RunArgs,
    out: &mut W,
    err: &mut E,
) -> Result<u8, KctlError> {
    let tty_session = tty::TerminalSession::enter(args.tty, err);
    let effective_tty = tty_session.is_some();
    let effective_args = if effective_tty == args.tty {
        Cow::Borrowed(args)
    } else {
        let mut adjusted = args.clone();
        adjusted.tty = effective_tty;
        Cow::Owned(adjusted)
    };
    let create_result = if args.quiet {
        let mut sink = io::sink();
        kctl_cmd_workloads::run_run(ctx, effective_args.as_ref(), &mut sink).await
    } else {
        kctl_cmd_workloads::run_run(ctx, effective_args.as_ref(), out).await
    };
    if let Err(error) = create_result {
        drop(tty_session);
        return Err(error.into());
    }
    let namespace = ctx.effective_namespace(args.namespace.as_deref());
    let pod_name = args.name.trim();
    let attach_result = wait_and_attach_run_pod(
        ctx,
        &namespace,
        args,
        effective_tty,
        tty_session.as_ref(),
        out,
        err,
    )
    .await;
    drop(tty_session);
    if args.rm && args.dry_run == DryRunMode::None {
        delete_run_pod_best_effort(ctx, &namespace, pod_name, args.quiet, out, err).await;
    }
    let code = attach_result?;
    ensure_clean_warnings(ctx)?;
    Ok(code)
}

async fn wait_and_attach_run_pod<W: Write, E: Write>(
    ctx: &CommandContext,
    namespace: &str,
    args: &RunArgs,
    effective_tty: bool,
    tty_session: Option<&tty::TerminalSession>,
    out: &mut W,
    err: &mut E,
) -> Result<u8, KctlError> {
    let pod_name = args.name.trim();
    let timeout_secs = args.pod_running_timeout_secs.unwrap_or(60);
    kctl_cmd_stream::wait_for_container_running(
        ctx,
        namespace,
        pod_name,
        Some(pod_name),
        false,
        Duration::from_secs(timeout_secs),
    )
    .await?;
    if effective_tty && !args.quiet {
        drop(out.write_all(b"If you don't see a command prompt, try pressing enter.\n"));
        drop(out.flush());
    }
    let attach_args = AttachArgs {
        pod: pod_name.to_owned(),
        namespace: Some(namespace.to_owned()),
        container: Some(pod_name.to_owned()),
        stdin: args.stdin,
        stdout: true,
        stderr: !effective_tty,
        tty: effective_tty,
        quiet: args.quiet,
        pod_running_timeout_secs: args.pod_running_timeout_secs,
    };
    let resize = tty_session.map(tty::TerminalSession::spawn_resize_stream);
    let stdin = StdinStream::new(args.stdin);
    let stdout = BlockingWriter(out);
    let stderr = BlockingWriter(err);
    race_with_signal(
        kctl_cmd_stream::run_attach_with_resize(ctx, &attach_args, stdin, stdout, stderr, resize),
        effective_tty,
    )
    .await
}

async fn delete_run_pod_best_effort<W: Write, E: Write>(
    ctx: &CommandContext,
    namespace: &str,
    pod_name: &str,
    quiet: bool,
    out: &mut W,
    err: &mut E,
) {
    let delete_args = DeleteArgs {
        resources: vec!["pod".to_owned()],
        names: vec![pod_name.to_owned()],
        namespace: Some(namespace.to_owned()),
        wait: false,
        ..DeleteArgs::default()
    };
    let mut sink = io::sink();
    match kctl_cmd_core::run_delete(ctx, &delete_args, &mut sink).await {
        Ok(()) => {
            if !quiet {
                drop(writeln!(out, "pod \"{pod_name}\" deleted"));
                drop(out.flush());
            }
        }
        Err(error) => {
            drop(writeln!(
                err,
                "warning: failed to delete pod \"{pod_name}\": {error}"
            ));
        }
    }
}

fn run_top<W: Write>(flags: &GlobalFlags, args: &TopArgs, out: &mut W) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_top(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_events<W: Write>(
    flags: &GlobalFlags,
    args: &EventsArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_events(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_auth_can_i<W: Write>(
    flags: &GlobalFlags,
    args: &AuthCanIArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_auth_can_i(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_auth_whoami<W: Write>(
    flags: &GlobalFlags,
    args: &AuthWhoamiArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_auth_whoami(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_auth_reconcile<W: Write>(
    flags: &GlobalFlags,
    args: &AuthReconcileArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_auth_reconcile(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_certificate<W: Write>(
    flags: &GlobalFlags,
    args: &CertificateArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_certificate(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_cordon<W: Write>(
    flags: &GlobalFlags,
    args: &CordonArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_cordon(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_uncordon<W: Write>(
    flags: &GlobalFlags,
    args: &UncordonArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_uncordon(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_drain<W: Write>(
    flags: &GlobalFlags,
    args: &DrainArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_drain(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_taint<W: Write>(
    flags: &GlobalFlags,
    args: &TaintArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_taint(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_cluster_info<W: Write>(flags: &GlobalFlags, out: &mut W) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_cluster_info(&ctx, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_edit<W: Write>(flags: &GlobalFlags, args: &EditArgs, out: &mut W) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_workloads::run_edit(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_logs<W: Write>(flags: &GlobalFlags, args: &LogsArgs, out: &mut W) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_stream::run_logs(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_port_forward<W: Write>(
    flags: &GlobalFlags,
    args: &PortForwardArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        match select2(
            Box::pin(kctl_cmd_stream::run_port_forward(&ctx, args, out, None)),
            tty::wait_for_terminate_signal(false),
        )
        .await
        {
            Select2::First(result) => {
                let _mappings = result?;
                ensure_clean_warnings(&ctx)?;
                Ok(())
            }
            Select2::Second(_) => {
                tty::restore_global();
                Ok(())
            }
        }
    })
}

fn run_cp<W: Write>(flags: &GlobalFlags, args: &CpArgs, out: &mut W) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        kctl_cmd_stream::run_cp(&ctx, args, out).await?;
        ensure_clean_warnings(&ctx)?;
        Ok(())
    })
}

fn run_debug<W: Write, E: Write>(
    flags: &GlobalFlags,
    args: &DebugArgs,
    out: &mut W,
    err: &mut E,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    let exit_code = runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        if !args.attach {
            kctl_cmd_stream::run_debug(&ctx, args, out).await?;
            ensure_clean_warnings(&ctx)?;
            return Ok::<u8, KctlError>(0);
        }
        let tty_session = tty::TerminalSession::enter(args.tty, err);
        let effective_tty = tty_session.is_some();
        let effective_args = if effective_tty == args.tty {
            Cow::Borrowed(args)
        } else {
            let mut adjusted = args.clone();
            adjusted.tty = effective_tty;
            Cow::Owned(adjusted)
        };
        let resize = tty_session
            .as_ref()
            .map(tty::TerminalSession::spawn_resize_stream);
        let stdin = StdinStream::new(effective_args.stdin || effective_args.attach);
        let shared_out = RefCell::new(out);
        let stdout = SharedWriter(&shared_out);
        let mut status_out = SharedWriter(&shared_out);
        let stderr = BlockingWriter(err);
        let result = Box::pin(race_with_signal(
            kctl_cmd_stream::run_debug_with_attach(
                &ctx,
                effective_args.as_ref(),
                stdin,
                stdout,
                stderr,
                &mut status_out,
                resize,
            ),
            effective_tty,
        ))
        .await;
        drop(tty_session);
        let code = result?;
        ensure_clean_warnings(&ctx)?;
        Ok(code)
    })?;
    exit_code_result(exit_code)
}

fn run_proxy<W: Write>(
    flags: &GlobalFlags,
    args: &ProxyArgs,
    out: &mut W,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        match select2(
            Box::pin(kctl_cmd_stream::run_proxy(&ctx, args, out, None)),
            tty::wait_for_terminate_signal(false),
        )
        .await
        {
            Select2::First(result) => {
                let _addr = result?;
                ensure_clean_warnings(&ctx)?;
                Ok(())
            }
            Select2::Second(_) => {
                tty::restore_global();
                Ok(())
            }
        }
    })
}

fn run_exec<W: Write, E: Write>(
    flags: &GlobalFlags,
    args: &ExecArgs,
    out: &mut W,
    err: &mut E,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    let exit_code = runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        let tty_session = tty::TerminalSession::enter(args.tty, err);
        let effective_tty = tty_session.is_some();
        let effective_args = if effective_tty == args.tty {
            Cow::Borrowed(args)
        } else {
            let mut adjusted = args.clone();
            adjusted.tty = effective_tty;
            adjusted.stderr = !effective_tty;
            Cow::Owned(adjusted)
        };
        let resize = tty_session
            .as_ref()
            .map(tty::TerminalSession::spawn_resize_stream);
        let stdin = StdinStream::new(effective_args.stdin);
        let stdout = BlockingWriter(out);
        let stderr = BlockingWriter(err);
        let result = race_with_signal(
            kctl_cmd_stream::run_exec_with_resize(
                &ctx,
                effective_args.as_ref(),
                stdin,
                stdout,
                stderr,
                resize,
            ),
            effective_tty,
        )
        .await;
        drop(tty_session);
        let code = result?;
        ensure_clean_warnings(&ctx)?;
        Ok::<u8, KctlError>(code)
    })?;
    exit_code_result(exit_code)
}

fn run_attach<W: Write, E: Write>(
    flags: &GlobalFlags,
    args: &AttachArgs,
    out: &mut W,
    err: &mut E,
) -> Result<(), KctlError> {
    let runtime = build_runtime()?;
    let exit_code = runtime.block_on(async {
        let ctx = CommandContext::connect(flags).await?;
        let tty_session = tty::TerminalSession::enter(args.tty, err);
        let effective_tty = tty_session.is_some();
        let effective_args = if effective_tty == args.tty {
            Cow::Borrowed(args)
        } else {
            let mut adjusted = args.clone();
            adjusted.tty = effective_tty;
            adjusted.stderr = !effective_tty;
            Cow::Owned(adjusted)
        };
        let resize = tty_session
            .as_ref()
            .map(tty::TerminalSession::spawn_resize_stream);
        let stdin = StdinStream::new(effective_args.stdin);
        let stdout = BlockingWriter(out);
        let stderr = BlockingWriter(err);
        let result = race_with_signal(
            kctl_cmd_stream::run_attach_with_resize(
                &ctx,
                effective_args.as_ref(),
                stdin,
                stdout,
                stderr,
                resize,
            ),
            effective_tty,
        )
        .await;
        drop(tty_session);
        let code = result?;
        ensure_clean_warnings(&ctx)?;
        Ok::<u8, KctlError>(code)
    })?;
    exit_code_result(exit_code)
}

struct SharedWriter<'a, W>(&'a RefCell<&'a mut W>);

impl<W: io::Write> SharedWriter<'_, W> {
    fn with_writer<R>(&self, f: impl FnOnce(&mut W) -> io::Result<R>) -> io::Result<R> {
        let mut guard = self.0.try_borrow_mut().map_err(io::Error::other)?;
        f(&mut guard)
    }
}

impl<W: io::Write> io::Write for SharedWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.with_writer(|writer| writer.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.with_writer(io::Write::flush)
    }
}

impl<W: io::Write> AsyncWrite for SharedWriter<'_, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.with_writer(|writer| writer.write(buf)))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.with_writer(io::Write::flush))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.with_writer(io::Write::flush))
    }
}

struct BlockingWriter<W>(W);

impl<W: io::Write + Unpin> AsyncWrite for BlockingWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        Poll::Ready(this.0.write(buf))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Poll::Ready(this.0.flush())
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Poll::Ready(this.0.flush())
    }
}

enum StdinStream {
    Empty,
    Live(LiveStdinStream),
}

struct LiveStdinStream {
    receiver: std::sync::mpsc::Receiver<Vec<u8>>,
    pending: Option<(Vec<u8>, usize)>,
    waker: Arc<Mutex<Option<Waker>>>,
    eof: bool,
}

impl StdinStream {
    fn new(enabled: bool) -> Self {
        if !enabled {
            return Self::Empty;
        }
        Self::Live(LiveStdinStream::spawn())
    }
}

impl LiveStdinStream {
    fn spawn() -> Self {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<Vec<u8>>(4);
        let waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let thread_waker = Arc::clone(&waker);
        drop(std::thread::spawn(move || {
            let mut stdin = io::stdin();
            let mut buffer = [0u8; 8192];
            loop {
                match stdin.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => {
                        let Some(chunk) = buffer.get(..count) else {
                            break;
                        };
                        if sender.send(chunk.to_vec()).is_err() {
                            break;
                        }
                    }
                }
                if let Ok(mut guard) = thread_waker.lock() {
                    if let Some(waker) = guard.take() {
                        waker.wake();
                    }
                }
            }
            if let Ok(mut guard) = thread_waker.lock() {
                if let Some(waker) = guard.take() {
                    waker.wake();
                }
            }
        }));
        Self {
            receiver,
            pending: None,
            waker,
            eof: false,
        }
    }
}

impl AsyncRead for StdinStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self::Live(this) = self.get_mut() else {
            return Poll::Ready(Ok(()));
        };
        if let Some((chunk, offset)) = this.pending.take() {
            let remaining = chunk.get(offset..).unwrap_or(&[]);
            let take = remaining.len().min(buf.remaining());
            if let Some(slice) = remaining.get(..take) {
                buf.put_slice(slice);
            }
            if offset.saturating_add(take) < chunk.len() {
                this.pending = Some((chunk, offset.saturating_add(take)));
            }
            return Poll::Ready(Ok(()));
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }
        if let Ok(mut guard) = this.waker.lock() {
            *guard = Some(cx.waker().clone());
        }
        match this.receiver.try_recv() {
            Ok(chunk) => {
                let take = chunk.len().min(buf.remaining());
                if let Some(slice) = chunk.get(..take) {
                    buf.put_slice(slice);
                }
                if take < chunk.len() {
                    this.pending = Some((chunk, take));
                }
                Poll::Ready(Ok(()))
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => Poll::Pending,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                this.eof = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}
