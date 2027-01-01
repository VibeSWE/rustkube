//! Hardened opt-in read-write CRI v1 RPC handlers (N3: `--cri-socket-rw` and
//! `--cri-socket-allow-exec`).
//!
//! Enforces every admission and timeout invariant proved in
//! `RustKube.N3CriRwSecurity`:
//! - Refuses `privileged = true` sandboxes and containers (`PermissionDenied`).
//! - Refuses `hostNetwork`, `hostPID`, `hostIPC` (`NamespaceMode.NODE = 2`).
//! - Refuses host mounts, host devices, and custom sysctls over the CRI RW
//!   socket (`PermissionDenied`).
//! - Clamps `ExecSync` timeouts into `[1, 300]` s (default 30 s) and
//!   `StopContainer` grace periods into `[0, 300]` s.
//! - Rejects `ExecSync` unless `AccessMode::ReadWrite { allow_exec: true }`.

use std::time::Duration;

use bytes::Bytes;
use rk_csi_node::proto::Message;
use rk_csi_node::server::decode_request;
use rk_csi_node::{Code, Status};
use rk_kubelet::runtime::{
    ContainerConfig, ImageService, PodNamespaceModes, PodRuntime, SandboxConfig, SecurityConfig,
    container_id,
};

use crate::handler::{CriReadOnlyHandler, map_rt_err};
use crate::policy::{AccessMode, clamp_exec_timeout, clamp_stop_timeout, validate_cri_id};
use crate::proto;

/// Default stop timeout for `StopPodSandbox` (CRI `StopPodSandboxRequest` has
/// no timeout field).
const DEFAULT_STOP_SANDBOX_GRACE: Duration = Duration::from_secs(10);

fn check_no_host_namespaces(ns: Option<&proto::NamespaceOption>) -> Result<bool, Status> {
    let Some(opts) = ns else {
        return Ok(false);
    };
    if opts.network == proto::NAMESPACE_MODE_NODE {
        return Err(Status::new(
            Code::PermissionDenied,
            "CRI RW facade forbids hostNetwork (NamespaceMode.NODE)",
        ));
    }
    if opts.pid == proto::NAMESPACE_MODE_NODE {
        return Err(Status::new(
            Code::PermissionDenied,
            "CRI RW facade forbids hostPID (NamespaceMode.NODE)",
        ));
    }
    if opts.ipc == proto::NAMESPACE_MODE_NODE {
        return Err(Status::new(
            Code::PermissionDenied,
            "CRI RW facade forbids hostIPC (NamespaceMode.NODE)",
        ));
    }
    Ok(opts.pid == proto::NAMESPACE_MODE_POD)
}

fn parse_optional_id(label: &str, v: Option<&proto::Int64Value>) -> Result<u32, Status> {
    match v {
        None => Ok(0),
        Some(iv) => u32::try_from(iv.value).map_err(|e| {
            Status::new(
                Code::InvalidArgument,
                format!(
                    "{label} must be within 0..=u32::MAX (got {}): {e}",
                    iv.value
                ),
            )
        }),
    }
}

impl<R: PodRuntime, I: ImageService> CriReadOnlyHandler<R, I> {
    pub(crate) async fn handle_run_pod_sandbox(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::RunPodSandboxRequest = decode_request(&raw)?;
        let Some(cfg) = req.config else {
            return Err(Status::new(Code::InvalidArgument, "config is required"));
        };
        let Some(meta) = cfg.metadata else {
            return Err(Status::new(
                Code::InvalidArgument,
                "config.metadata is required",
            ));
        };
        validate_cri_id("pod_sandbox_metadata.uid", &meta.uid)
            .map_err(|msg| Status::new(Code::InvalidArgument, msg))?;
        validate_cri_id("pod_sandbox_metadata.name", &meta.name)
            .map_err(|msg| Status::new(Code::InvalidArgument, msg))?;
        validate_cri_id("pod_sandbox_metadata.namespace", &meta.namespace)
            .map_err(|msg| Status::new(Code::InvalidArgument, msg))?;

        let mut share_pid = false;
        if let Some(linux) = &cfg.linux {
            if !linux.sysctls.is_empty() {
                return Err(Status::new(
                    Code::PermissionDenied,
                    "CRI RW facade forbids custom sysctls",
                ));
            }
            if let Some(sc) = &linux.security_context {
                if sc.privileged {
                    return Err(Status::new(
                        Code::PermissionDenied,
                        "CRI RW facade forbids privileged sandboxes",
                    ));
                }
                share_pid = check_no_host_namespaces(sc.namespace_options.as_ref())?;
            }
        }

        let sb_cfg = SandboxConfig {
            pod_uid: meta.uid.clone(),
            name: meta.name,
            namespace: meta.namespace,
            hostname: cfg.hostname,
            labels: cfg.labels,
            host_network: false,
            share_pid,
            host_pid: false,
            host_ipc: false,
            runtime_handler: req.runtime_handler,
            privileged: false,
            ..SandboxConfig::default()
        };
        self.runtime
            .create_sandbox(&sb_cfg)
            .await
            .map_err(|e| map_rt_err("create_sandbox", &e))?;

        Ok(proto::RunPodSandboxResponse {
            pod_sandbox_id: sb_cfg.pod_uid,
        }
        .encode_to_vec())
    }

    pub(crate) async fn handle_stop_pod_sandbox(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::StopPodSandboxRequest = decode_request(&raw)?;
        validate_cri_id("pod_sandbox_id", &req.pod_sandbox_id)
            .map_err(|msg| Status::new(Code::InvalidArgument, msg))?;
        self.runtime
            .stop_sandbox(&req.pod_sandbox_id, DEFAULT_STOP_SANDBOX_GRACE)
            .await
            .map_err(|e| map_rt_err("stop_sandbox", &e))?;
        Ok(proto::StopPodSandboxResponse {}.encode_to_vec())
    }

    pub(crate) async fn handle_remove_pod_sandbox(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::RemovePodSandboxRequest = decode_request(&raw)?;
        validate_cri_id("pod_sandbox_id", &req.pod_sandbox_id)
            .map_err(|msg| Status::new(Code::InvalidArgument, msg))?;
        self.runtime
            .remove_sandbox(&req.pod_sandbox_id)
            .await
            .map_err(|e| map_rt_err("remove_sandbox", &e))?;
        Ok(proto::RemovePodSandboxResponse {}.encode_to_vec())
    }

    pub(crate) async fn handle_create_container(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::CreateContainerRequest = decode_request(&raw)?;
        validate_cri_id("pod_sandbox_id", &req.pod_sandbox_id)
            .map_err(|msg| Status::new(Code::InvalidArgument, msg))?;
        let Some(cfg) = req.config else {
            return Err(Status::new(Code::InvalidArgument, "config is required"));
        };
        let Some(meta) = cfg.metadata else {
            return Err(Status::new(
                Code::InvalidArgument,
                "config.metadata is required",
            ));
        };
        validate_cri_id("container_metadata.name", &meta.name)
            .map_err(|msg| Status::new(Code::InvalidArgument, msg))?;
        let image_name = cfg.image.as_ref().map_or("", |i| i.image.as_str());
        if image_name.is_empty() {
            return Err(Status::new(
                Code::InvalidArgument,
                "config.image.image is required",
            ));
        }

        // Security invariant (`RustKube.N3CriRwSecurity::cri_rw_forbids_privileged_mounts_and_devices`):
        // Never admit host mounts, host devices, privileged containers, or host namespaces.
        if !cfg.mounts.is_empty() {
            return Err(Status::new(
                Code::PermissionDenied,
                "CRI RW facade forbids host mounts",
            ));
        }
        if !cfg.devices.is_empty() {
            return Err(Status::new(
                Code::PermissionDenied,
                "CRI RW facade forbids host device mappings",
            ));
        }
        let mut security = SecurityConfig::default();
        if let Some(sc) = cfg.linux.as_ref().and_then(|l| l.security_context.as_ref()) {
            if sc.privileged {
                return Err(Status::new(
                    Code::PermissionDenied,
                    "CRI RW facade forbids privileged containers",
                ));
            }
            let _ = check_no_host_namespaces(sc.namespace_options.as_ref())?;
            security.uid = parse_optional_id("run_as_user", sc.run_as_user.as_ref())?;
            security.gid = parse_optional_id("run_as_group", sc.run_as_group.as_ref())?;
            security.readonly_rootfs = sc.readonly_rootfs;
            security.no_new_privs = sc.no_new_privs;
        }

        let sandboxes = self
            .runtime
            .list_sandboxes()
            .await
            .map_err(|e| map_rt_err("list_sandboxes", &e))?;
        let Some(sb) = sandboxes
            .into_iter()
            .find(|s| s.pod_uid == req.pod_sandbox_id)
        else {
            return Err(Status::new(
                Code::NotFound,
                format!("pod sandbox {:?} not found", req.pod_sandbox_id),
            ));
        };

        let Some(image_ref) = self
            .images
            .image_status(image_name)
            .await
            .map_err(|e| map_rt_err("image_status", &e))?
        else {
            return Err(Status::new(
                Code::NotFound,
                format!("image {image_name:?} not present locally; call PullImage first"),
            ));
        };

        let cid = container_id(&req.pod_sandbox_id, &meta.name, meta.attempt);
        let mut argv = cfg.command;
        argv.extend(cfg.args);
        let env = cfg.envs.into_iter().map(|kv| (kv.key, kv.value)).collect();

        let ctr_cfg = ContainerConfig {
            pod_uid: req.pod_sandbox_id,
            pod_name: sb.name,
            pod_namespace: sb.namespace,
            name: meta.name,
            attempt: meta.attempt,
            id: cid.clone(),
            image: image_ref,
            argv,
            env,
            working_dir: cfg.working_dir,
            security,
            log_path: cfg.log_path,
            stdin: cfg.stdin,
            stdin_once: cfg.stdin_once,
            tty: cfg.tty,
            pod_namespaces: Some(PodNamespaceModes {
                host_network: false,
                host_pid: false,
                host_ipc: false,
                share_pid: sb.share_pid.unwrap_or(false),
            }),
            ..ContainerConfig::default()
        };
        self.runtime
            .create_container(&ctr_cfg)
            .await
            .map_err(|e| map_rt_err("create_container", &e))?;

        Ok(proto::CreateContainerResponse { container_id: cid }.encode_to_vec())
    }

    pub(crate) async fn handle_start_container(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::StartContainerRequest = decode_request(&raw)?;
        validate_cri_id("container_id", &req.container_id)
            .map_err(|msg| Status::new(Code::InvalidArgument, msg))?;
        self.runtime
            .start_container(&req.container_id)
            .await
            .map_err(|e| map_rt_err("start_container", &e))?;
        Ok(proto::StartContainerResponse {}.encode_to_vec())
    }

    pub(crate) async fn handle_stop_container(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::StopContainerRequest = decode_request(&raw)?;
        validate_cri_id("container_id", &req.container_id)
            .map_err(|msg| Status::new(Code::InvalidArgument, msg))?;
        let grace = clamp_stop_timeout(req.timeout);
        self.runtime
            .stop_container(&req.container_id, grace)
            .await
            .map_err(|e| map_rt_err("stop_container", &e))?;
        Ok(proto::StopContainerResponse {}.encode_to_vec())
    }

    pub(crate) async fn handle_remove_container(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::RemoveContainerRequest = decode_request(&raw)?;
        validate_cri_id("container_id", &req.container_id)
            .map_err(|msg| Status::new(Code::InvalidArgument, msg))?;
        self.runtime
            .remove_container(&req.container_id)
            .await
            .map_err(|e| map_rt_err("remove_container", &e))?;
        Ok(proto::RemoveContainerResponse {}.encode_to_vec())
    }

    pub(crate) async fn handle_pull_image(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::PullImageRequest = decode_request(&raw)?;
        let image_name = req.image.as_ref().map_or("", |i| i.image.as_str());
        if image_name.is_empty() {
            return Err(Status::new(Code::InvalidArgument, "image is required"));
        }
        let pulled = self
            .images
            .pull_image(image_name, &[])
            .await
            .map_err(|e| map_rt_err("pull_image", &e))?;
        Ok(proto::PullImageResponse {
            image_ref: pulled.image_id,
        }
        .encode_to_vec())
    }

    pub(crate) async fn handle_exec_sync(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        if !matches!(self.access_mode, AccessMode::ReadWrite { allow_exec: true }) {
            return Err(Status::new(
                Code::PermissionDenied,
                "CRI ExecSync requires --cri-socket-rw and --cri-socket-allow-exec",
            ));
        }
        let req: proto::ExecSyncRequest = decode_request(&raw)?;
        validate_cri_id("container_id", &req.container_id)
            .map_err(|msg| Status::new(Code::InvalidArgument, msg))?;
        if req.cmd.is_empty() {
            return Err(Status::new(Code::InvalidArgument, "cmd must not be empty"));
        }
        let timeout = clamp_exec_timeout(req.timeout);
        let res = self
            .runtime
            .exec_sync(&req.container_id, &req.cmd, timeout)
            .await
            .map_err(|e| map_rt_err("exec_sync", &e))?;
        Ok(proto::ExecSyncResponse {
            stdout: res.output,
            stderr: Vec::new(),
            exit_code: res.exit_code,
        }
        .encode_to_vec())
    }
}
