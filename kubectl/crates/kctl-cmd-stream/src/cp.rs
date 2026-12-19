//! `kctl cp`: tar streaming upload/download with strict archive path safety.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use kctl_cmd_core::{CmdError, CommandContext};
use kctl_dyndoc::ScratchBuf;
use kctl_stream::{
    TarEntryKind, TarEntryRef, TarReader, encode_tar_end_of_archive, encode_tar_header,
    encode_tar_padding, sanitize_tar_path,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::exec::{ExecArgs, run_exec};
use crate::util::cmd_error;

const TAR_FEED_CHUNK: usize = 4096;

/// Parsed pod-side `cp` specification: `[<namespace>/]<pod>:<remote_path>`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CpSpec {
    /// Optional namespace parsed from the `namespace/pod` prefix.
    pub namespace: Option<String>,
    /// Pod name.
    pub pod: String,
    /// Remote path inside the pod.
    pub path: String,
}

impl CpSpec {
    /// Parses a pod-side `cp` endpoint specification.
    ///
    /// # Errors
    /// Returns a command error when the `:` separator is missing or the pod,
    /// namespace, or remote path component is empty.
    pub fn parse(raw: &str) -> Result<Self, CmdError> {
        let Some((left, path)) = raw.split_once(':') else {
            return Err(cmd_error(format!(
                "cp pod specification `{raw}` must be [<namespace>/]<pod>:<path>"
            )));
        };
        if left.is_empty() {
            return Err(cmd_error("cp pod name must not be empty"));
        }
        if path.is_empty() {
            return Err(cmd_error("cp remote path must not be empty"));
        }
        if let Some((namespace, pod)) = left.split_once('/') {
            if namespace.is_empty() || pod.is_empty() || pod.contains('/') {
                return Err(cmd_error(format!(
                    "cp pod specification `{raw}` has an invalid namespace/pod prefix"
                )));
            }
            return Ok(Self {
                namespace: Some(namespace.to_owned()),
                pod: pod.to_owned(),
                path: path.to_owned(),
            });
        }
        Ok(Self {
            namespace: None,
            pod: left.to_owned(),
            path: path.to_owned(),
        })
    }
}

/// Arguments for the `cp` command.
#[derive(Clone, Debug, Default)]
pub struct CpArgs {
    /// Local path or `[<ns>/]<pod>:<remote_path>` source.
    pub src: String,
    /// Local path or `[<ns>/]<pod>:<remote_path>` destination.
    pub dest: String,
    /// Explicit namespace override for the pod endpoint.
    pub namespace: Option<String>,
    /// Container name (`-c` / `--container`).
    pub container: Option<String>,
}

/// Executes `kctl cp`, uploading local paths to a pod or downloading from a pod.
///
/// # Errors
/// Returns a command error for argument, filesystem, exec, tar safety, or I/O
/// failures.
pub async fn run_cp(
    ctx: &CommandContext,
    args: &CpArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let src_pod = CpSpec::parse(&args.src).ok();
    let dest_pod = CpSpec::parse(&args.dest).ok();
    match (src_pod, dest_pod) {
        (None, Some(dest)) => {
            let namespace =
                ctx.effective_namespace(dest.namespace.as_deref().or(args.namespace.as_deref()));
            upload(
                ctx,
                Path::new(&args.src),
                &dest,
                &namespace,
                args.container.as_deref(),
            )
            .await
        }
        (Some(src), None) => {
            let namespace =
                ctx.effective_namespace(src.namespace.as_deref().or(args.namespace.as_deref()));
            download(
                ctx,
                &src,
                &namespace,
                args.container.as_deref(),
                Path::new(&args.dest),
                out,
            )
            .await
        }
        (Some(_), Some(_)) => Err(cmd_error(
            "cp requires exactly one of source or destination to be a pod path",
        )),
        (None, None) => Err(cmd_error(
            "cp requires one of source or destination to be [<namespace>/]<pod>:<path>",
        )),
    }
}

async fn upload(
    ctx: &CommandContext,
    local: &Path,
    dest: &CpSpec,
    namespace: &str,
    container: Option<&str>,
) -> Result<(), CmdError> {
    let metadata = fs::metadata(local).map_err(|error| {
        cmd_error(format!(
            "failed to access local path {}: {error}",
            local.display()
        ))
    })?;
    let base = local
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            cmd_error(format!(
                "local path {} has no usable file name",
                local.display()
            ))
        })?
        .to_owned();
    let trimmed = dest.path.trim_end_matches('/');
    let trimmed = if trimmed.is_empty() { "/" } else { trimmed };
    let (dest_dir, entry_name) = if metadata.is_dir() || dest.path.ends_with('/') || trimmed == "/"
    {
        (trimmed.to_owned(), base)
    } else {
        let probe = ExecArgs {
            pod: dest.pod.clone(),
            namespace: Some(namespace.to_owned()),
            container: container.map(str::to_owned),
            command: vec!["test".to_owned(), "-d".to_owned(), trimmed.to_owned()],
            stdin: false,
            stdout: false,
            stderr: false,
            tty: false,
            ..ExecArgs::default()
        };
        let is_remote_dir = run_exec(
            ctx,
            &probe,
            tokio::io::empty(),
            tokio::io::sink(),
            tokio::io::sink(),
        )
        .await
        .is_ok_and(|code| code == 0);
        if is_remote_dir {
            (trimmed.to_owned(), base)
        } else {
            let remote_path = Path::new(trimmed);
            let parent = remote_path
                .parent()
                .and_then(Path::to_str)
                .filter(|value| !value.is_empty())
                .unwrap_or("/");
            let file_name = remote_path
                .file_name()
                .and_then(|value| value.to_str())
                .filter(|value| !value.is_empty())
                .unwrap_or(&base);
            (parent.to_owned(), file_name.to_owned())
        }
    };
    let archive = build_upload_archive(local, &entry_name, metadata.is_dir())?;
    let args = ExecArgs {
        pod: dest.pod.clone(),
        namespace: Some(namespace.to_owned()),
        container: container.map(str::to_owned),
        command: vec![
            "tar".to_owned(),
            "-xmf".to_owned(),
            "-".to_owned(),
            "-C".to_owned(),
            dest_dir,
        ],
        stdin: true,
        stdout: true,
        stderr: true,
        tty: false,
        ..ExecArgs::default()
    };
    let reader = SliceReader::new(&archive);
    let mut stderr = CollectWriter::new();
    let code = run_exec(ctx, &args, reader, tokio::io::sink(), &mut stderr).await?;
    if code != 0 {
        return Err(cmd_error(format!(
            "tar upload failed with exit code {code}: {}",
            String::from_utf8_lossy(stderr.data.as_slice())
        )));
    }
    Ok(())
}

fn build_upload_archive(local: &Path, base: &str, is_dir: bool) -> Result<Vec<u8>, CmdError> {
    let mut archive = ScratchBuf::with_capacity(4096);
    if is_dir {
        append_directory(local, base, &mut archive)?;
    } else {
        append_file(local, base, &mut archive)?;
    }
    encode_tar_end_of_archive(&mut archive);
    Ok(archive.as_slice().to_vec())
}

fn append_directory(
    local: &Path,
    archive_path: &str,
    archive: &mut ScratchBuf,
) -> Result<(), CmdError> {
    let sanitized = sanitize_tar_path(archive_path)
        .map_err(|error| cmd_error(format!("unsafe upload path: {error}")))?;
    encode_tar_header(sanitized, 0, 0o755, true, archive)
        .map_err(|error| cmd_error(format!("tar header encode failed: {error}")))?;
    let mut children = Vec::new();
    let entries = fs::read_dir(local).map_err(|error| {
        cmd_error(format!(
            "failed to read local directory {}: {error}",
            local.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            cmd_error(format!(
                "failed to read local directory {}: {error}",
                local.display()
            ))
        })?;
        children.push(entry.path());
    }
    children.sort();
    for child in children {
        let Some(name) = child.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        let child_archive = format!("{archive_path}/{name}");
        let metadata = fs::metadata(&child).map_err(|error| {
            cmd_error(format!(
                "failed to stat local path {}: {error}",
                child.display()
            ))
        })?;
        if metadata.is_dir() {
            append_directory(&child, &child_archive, archive)?;
        } else if metadata.is_file() {
            append_file(&child, &child_archive, archive)?;
        }
    }
    Ok(())
}

fn append_file(local: &Path, archive_path: &str, archive: &mut ScratchBuf) -> Result<(), CmdError> {
    let sanitized = sanitize_tar_path(archive_path)
        .map_err(|error| cmd_error(format!("unsafe upload path: {error}")))?;
    let data = fs::read(local).map_err(|error| {
        cmd_error(format!(
            "failed to read local file {}: {error}",
            local.display()
        ))
    })?;
    let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    encode_tar_header(sanitized, size, 0o644, false, archive)
        .map_err(|error| cmd_error(format!("tar header encode failed: {error}")))?;
    archive.push_bytes(data.as_slice());
    encode_tar_padding(size, archive);
    Ok(())
}

async fn download(
    ctx: &CommandContext,
    src: &CpSpec,
    namespace: &str,
    container: Option<&str>,
    local_dest: &Path,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let (parent, base) = split_remote_path(&src.path)?;
    let args = ExecArgs {
        pod: src.pod.clone(),
        namespace: Some(namespace.to_owned()),
        container: container.map(str::to_owned),
        command: vec![
            "tar".to_owned(),
            "cf".to_owned(),
            "-".to_owned(),
            "-C".to_owned(),
            parent,
            base,
        ],
        stdin: false,
        stdout: true,
        stderr: true,
        tty: false,
        ..ExecArgs::default()
    };
    let mut stdout = CollectWriter::new();
    let mut stderr = CollectWriter::new();
    let code = run_exec(ctx, &args, tokio::io::empty(), &mut stdout, &mut stderr).await?;
    if code != 0 {
        return Err(cmd_error(format!(
            "tar download failed with exit code {code}: {}",
            String::from_utf8_lossy(stderr.data.as_slice())
        )));
    }
    extract_archive(&stdout.data, local_dest, out)
}

fn split_remote_path(path: &str) -> Result<(String, String), CmdError> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(cmd_error("remote path must not be empty"));
    }
    let Some(index) = trimmed.rfind('/') else {
        return Ok((".".to_owned(), trimmed.to_owned()));
    };
    let parent = if index == 0 {
        "/".to_owned()
    } else {
        trimmed
            .get(..index)
            .filter(|value| !value.is_empty())
            .unwrap_or(".")
            .to_owned()
    };
    let base = trimmed.get(index.saturating_add(1)..).unwrap_or("");
    if base.is_empty() {
        return Err(cmd_error("remote path has no base name"));
    }
    Ok((parent, base.to_owned()))
}

fn extract_archive(
    archive: &[u8],
    local_dest: &Path,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let root = prepare_destination(local_dest)?;
    let mut reader = TarReader::new();
    let mut offset = 0usize;
    while offset < archive.len() {
        let end = offset.saturating_add(TAR_FEED_CHUNK).min(archive.len());
        let Some(chunk) = archive.get(offset..end) else {
            break;
        };
        reader
            .feed(chunk)
            .map_err(|error| cmd_error(format!("tar feed failed: {error}")))?;
        offset = end;
        while let Some(entry) = reader
            .next_entry()
            .map_err(|error| cmd_error(format!("unsafe or corrupt tar archive: {error}")))?
        {
            extract_entry(&root, &entry, out)?;
        }
    }
    Ok(())
}

fn prepare_destination(local_dest: &Path) -> Result<PathBuf, CmdError> {
    match fs::metadata(local_dest) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(cmd_error(format!(
                "destination {} must be a directory",
                local_dest.display()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(local_dest).map_err(|create_error| {
                cmd_error(format!(
                    "failed to create destination {}: {create_error}",
                    local_dest.display()
                ))
            })?;
        }
        Err(error) => {
            return Err(cmd_error(format!(
                "failed to inspect destination {}: {error}",
                local_dest.display()
            )));
        }
    }
    fs::canonicalize(local_dest).map_err(|error| {
        cmd_error(format!(
            "failed to canonicalize destination {}: {error}",
            local_dest.display()
        ))
    })
}

fn ensure_no_symlink_components(
    root: &Path,
    relative: &Path,
    check_final: bool,
) -> Result<(), CmdError> {
    let mut cursor = root.to_path_buf();
    let components: Vec<_> = relative.components().collect();
    let limit = if check_final {
        components.len()
    } else {
        components.len().saturating_sub(1)
    };
    for component in components.iter().take(limit) {
        cursor.push(component);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(cmd_error(format!(
                    "tar entry path traverses symlink {}",
                    cursor.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(cmd_error(format!(
                    "failed to inspect {}: {error}",
                    cursor.display()
                )));
            }
        }
    }
    Ok(())
}

fn verify_parent_within_root(root: &Path, parent: &Path) -> Result<(), CmdError> {
    let canonical_parent = fs::canonicalize(parent).map_err(|error| {
        cmd_error(format!(
            "failed to canonicalize parent {}: {error}",
            parent.display()
        ))
    })?;
    if !canonical_parent.starts_with(root) {
        return Err(cmd_error(format!(
            "resolved parent {} escapes destination root",
            canonical_parent.display()
        )));
    }
    Ok(())
}

fn extract_entry(
    root: &Path,
    entry: &TarEntryRef<'_>,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    // Match upstream kubectl cp (v1.16+): never extract symlinks from tar
    // archives; emit a warning and skip to eliminate symlink/TOCTOU attacks.
    if entry.kind == TarEntryKind::Symlink {
        let link = entry.link_name.unwrap_or("");
        writeln!(
            out,
            "warning: skipping symlink: {:?} -> {:?}",
            entry.path, link
        )
        .map_err(|error| cmd_error(format!("failed to write cp warning: {error}")))?;
        return Ok(());
    }
    let sanitized = sanitize_tar_path(entry.path)
        .map_err(|error| cmd_error(format!("unsafe tar entry path: {error}")))?;
    let relative = relative_path(sanitized)?;
    let target = root.join(&relative);
    if !target.starts_with(root) {
        return Err(cmd_error(format!(
            "tar entry `{}` escapes destination root",
            entry.path
        )));
    }
    ensure_no_symlink_components(
        root,
        &relative,
        matches!(entry.kind, TarEntryKind::Directory | TarEntryKind::File),
    )?;
    match entry.kind {
        TarEntryKind::Directory => {
            fs::create_dir_all(&target).map_err(|error| {
                cmd_error(format!(
                    "failed to create directory {}: {error}",
                    target.display()
                ))
            })?;
            verify_parent_within_root(root, &target)?;
        }
        TarEntryKind::File => {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|error| {
                    cmd_error(format!(
                        "failed to create directory {}: {error}",
                        parent.display()
                    ))
                })?;
                verify_parent_within_root(root, parent)?;
            }
            fs::write(&target, entry.data).map_err(|error| {
                cmd_error(format!(
                    "failed to write extracted file {}: {error}",
                    target.display()
                ))
            })?;
        }
        TarEntryKind::Symlink => {}
        TarEntryKind::HardLink => {
            let link = entry
                .link_name
                .ok_or_else(|| cmd_error("hardlink entry is missing link target"))?;
            let sanitized_link = sanitize_tar_path(link)
                .map_err(|error| cmd_error(format!("unsafe hardlink target: {error}")))?;
            let relative_link = relative_path(sanitized_link)?;
            ensure_no_symlink_components(root, &relative_link, true)?;
            let source = root.join(&relative_link);
            if !source.starts_with(root) {
                return Err(cmd_error("tar hardlink target escapes destination root"));
            }
            let canonical_source = fs::canonicalize(&source).map_err(|error| {
                cmd_error(format!(
                    "failed to resolve hardlink source {}: {error}",
                    source.display()
                ))
            })?;
            if !canonical_source.starts_with(root) {
                return Err(cmd_error("tar hardlink target escapes destination root"));
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|error| {
                    cmd_error(format!(
                        "failed to create directory {}: {error}",
                        parent.display()
                    ))
                })?;
                verify_parent_within_root(root, parent)?;
            }
            fs::hard_link(&canonical_source, &target).map_err(|error| {
                cmd_error(format!(
                    "failed to create hardlink {}: {error}",
                    target.display()
                ))
            })?;
        }
        TarEntryKind::Other(_) => {
            return Err(cmd_error(format!(
                "unsupported tar entry kind for `{}`",
                entry.path
            )));
        }
    }
    Ok(())
}

fn relative_path(sanitized: &str) -> Result<PathBuf, CmdError> {
    let mut relative = PathBuf::new();
    for component in Path::new(sanitized).components() {
        match component {
            Component::Normal(part) => relative.push(part),
            Component::CurDir => {}
            _ => {
                return Err(cmd_error(format!(
                    "tar path `{sanitized}` contains a non-relative component"
                )));
            }
        }
    }
    if relative.as_os_str().is_empty() {
        return Err(cmd_error("tar entry resolves to an empty path"));
    }
    Ok(relative)
}

struct SliceReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }
}

impl AsyncRead for SliceReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let remaining = self.data.get(self.position..).unwrap_or(&[]);
        let take = remaining.len().min(buf.remaining());
        if take == 0 {
            return Poll::Ready(Ok(()));
        }
        let Some(chunk) = remaining.get(..take) else {
            return Poll::Ready(Ok(()));
        };
        buf.put_slice(chunk);
        self.position = self.position.saturating_add(take);
        Poll::Ready(Ok(()))
    }
}

struct CollectWriter {
    data: Vec<u8>,
}

impl CollectWriter {
    fn new() -> Self {
        Self { data: Vec::new() }
    }
}

impl AsyncWrite for CollectWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.data.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
