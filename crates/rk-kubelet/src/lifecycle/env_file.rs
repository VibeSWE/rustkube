//! `env[].valueFrom.fileKeyRef` (KEP-3721 `EnvFiles`) resolution with
//! TOCTOU-free `openat(..., O_NOFOLLOW)` volume confinement.

use std::io::Read as _;
use std::path::Path;

use rk_api_core::core_v1 as v1;

use crate::error::{ErrorKind, Result, err};

/// Maximum envfile size (1 MiB, matching upstream kubelet bounds).
const MAX_ENV_FILE_BYTES: u64 = 1024 * 1024;

/// Opens `rel_path` strictly beneath `root` without following any symlink in
/// intermediate directories or the leaf file, returning a regular-file handle
/// verified to be within [`MAX_ENV_FILE_BYTES`].
#[cfg(target_os = "linux")]
fn open_confined_env_file(
    root: &Path,
    rel_path: &str,
    vol_name: &str,
    optional: bool,
) -> Result<Option<std::fs::File>> {
    use std::os::fd::AsFd as _;

    use rk_mount::rustix::fs::{FileType, Mode, OFlags, fstat, open, openat};
    use rk_mount::rustix::io::Errno;

    let mut dir_fd = match open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) if optional => return Ok(None),
        Err(e) => {
            return Err(err(
                ErrorKind::Config,
                format!("fileKeyRef {vol_name:?}/{rel_path:?}: {e}"),
            ));
        }
    };
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    let Some((leaf, parents)) = parts.split_last() else {
        return Err(err(
            ErrorKind::Config,
            format!("fileKeyRef: invalid path {rel_path:?}"),
        ));
    };
    for &seg in parents {
        dir_fd = match openat(
            dir_fd.as_fd(),
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if optional => return Ok(None),
            Err(e) => {
                return Err(err(
                    ErrorKind::Config,
                    format!("fileKeyRef {vol_name:?}/{rel_path:?}: {e}"),
                ));
            }
        };
    }
    let file_fd = match openat(
        dir_fd.as_fd(),
        *leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) if optional => return Ok(None),
        Err(e) => {
            return Err(err(
                ErrorKind::Config,
                format!("fileKeyRef {vol_name:?}/{rel_path:?}: {e}"),
            ));
        }
    };
    let st = fstat(file_fd.as_fd()).map_err(|e| {
        err(
            ErrorKind::Config,
            format!("fileKeyRef {vol_name:?}/{rel_path:?}: {e}"),
        )
    })?;
    let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || size > MAX_ENV_FILE_BYTES {
        return Err(err(
            ErrorKind::Config,
            format!("fileKeyRef {vol_name:?}/{rel_path:?}: not a readable regular file"),
        ));
    }
    Ok(Some(std::fs::File::from(file_fd)))
}

#[cfg(not(target_os = "linux"))]
fn open_confined_env_file(
    root: &Path,
    rel_path: &str,
    vol_name: &str,
    optional: bool,
) -> Result<Option<std::fs::File>> {
    let full = root.join(rel_path);
    let meta = match std::fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(_) if optional => return Ok(None),
        Err(e) => {
            return Err(err(
                ErrorKind::Config,
                format!("fileKeyRef {vol_name:?}/{rel_path:?}: {e}"),
            ));
        }
    };
    if !meta.file_type().is_file() || meta.len() > MAX_ENV_FILE_BYTES {
        return Err(err(
            ErrorKind::Config,
            format!("fileKeyRef {vol_name:?}/{rel_path:?}: not a readable regular file"),
        ));
    }
    std::fs::File::open(&full).map(Some).map_err(|e| {
        err(
            ErrorKind::Config,
            format!("fileKeyRef {vol_name:?}/{rel_path:?}: {e}"),
        )
    })
}

/// Resolves an `env[].valueFrom.fileKeyRef` (KEP-3721 `EnvFiles`) entry from
/// a mounted pod volume's `KEY=VALUE` file, confining `path` within the volume
/// root and honoring `optional: true`.
pub(super) fn resolve_file_key_ref(
    fkr: &v1::FileKeySelector,
    vols: Option<&crate::volumes::PodVolumes>,
) -> Result<Option<String>> {
    let opt = fkr.optional.unwrap_or(false);
    if fkr.path.is_empty()
        || fkr.path.starts_with('/')
        || fkr.path.contains('\0')
        || fkr.path.split('/').any(|s| s == "..")
    {
        return Err(err(
            ErrorKind::Config,
            format!("fileKeyRef: invalid path {:?}", fkr.path),
        ));
    }
    let Some(root) = vols.and_then(|v| v.paths.get(&fkr.volume_name)) else {
        if opt {
            return Ok(None);
        }
        return Err(err(
            ErrorKind::Config,
            format!("fileKeyRef: volume {:?} not found", fkr.volume_name),
        ));
    };
    let Some(file) = open_confined_env_file(root, &fkr.path, &fkr.volume_name, opt)? else {
        return Ok(None);
    };
    let mut buf = Vec::new();
    let limit = MAX_ENV_FILE_BYTES.saturating_add(1);
    file.take(limit).read_to_end(&mut buf).map_err(|e| {
        err(
            ErrorKind::Config,
            format!("fileKeyRef {:?}/{:?}: {e}", fkr.volume_name, fkr.path),
        )
    })?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_ENV_FILE_BYTES {
        return Err(err(
            ErrorKind::Config,
            format!(
                "fileKeyRef {:?}/{:?}: file exceeds maximum allowed size",
                fkr.volume_name, fkr.path
            ),
        ));
    }
    let text = String::from_utf8(buf).map_err(|e| {
        err(
            ErrorKind::Config,
            format!("fileKeyRef {:?}/{:?}: {e}", fkr.volume_name, fkr.path),
        )
    })?;
    let mut lines = text.lines();
    while let Some(raw_line) = lines.next() {
        let line = raw_line
            .trim_end_matches('\r')
            .trim_start_matches([' ', '\t']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key_trimmed = k.trim();
        let val_trimmed = v.trim_start_matches([' ', '\t']);
        // Upstream KEP-3721 single-quoted values (multi-line + inline `# comment`).
        if let Some(after_open) = val_trimmed.strip_prefix('\'') {
            let mut val_buf = String::new();
            let mut rest = after_open;
            let closed = loop {
                if let Some((before_close, after_close)) = rest.split_once('\'') {
                    val_buf.push_str(before_close);
                    let trailing = after_close.trim_start_matches([' ', '\t']);
                    if !trailing.is_empty() && !trailing.starts_with('#') {
                        return Err(err(
                            ErrorKind::Config,
                            format!(
                                "fileKeyRef {:?}/{:?}: unexpected trailing content after closing quote",
                                fkr.volume_name, fkr.path
                            ),
                        ));
                    }
                    break true;
                }
                val_buf.push_str(rest);
                val_buf.push('\n');
                match lines.next() {
                    Some(next_line) => rest = next_line.trim_end_matches('\r'),
                    None => break false,
                }
            };
            if !closed {
                return Err(err(
                    ErrorKind::Config,
                    format!(
                        "fileKeyRef {:?}/{:?}: unclosed single quote",
                        fkr.volume_name, fkr.path
                    ),
                ));
            }
            if key_trimmed == fkr.key {
                return Ok(Some(val_buf));
            }
            continue;
        }
        if key_trimmed == fkr.key {
            let trimmed = v.trim();
            let val = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(trimmed);
            return Ok(Some(val.to_owned()));
        }
    }
    if opt {
        Ok(None)
    } else {
        Err(err(
            ErrorKind::Config,
            format!(
                "couldn't find key {} in file {:?} of volume {:?}",
                fkr.key, fkr.path, fkr.volume_name
            ),
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::super::*;

    #[test]
    fn file_key_ref_supports_single_quoted_multiline_and_inline_comments() {
        let dir = tempfile::tempdir().unwrap();
        let vol_dir = dir.path().join("config");
        std::fs::create_dir_all(&vol_dir).unwrap();
        std::fs::write(
            vol_dir.join("config.env"),
            "CONFIG_1='value1' # inline comment\nCONFIG_2='line1\nline2'\n",
        )
        .unwrap();

        let pod = v1::Pod::default();
        let img = ImageRef {
            user: "1000:1000".to_owned(),
            ..ImageRef::default()
        };
        let c = v1::Container {
            name: "use-envfile".to_owned(),
            env: vec![
                v1::EnvVar {
                    name: "CONFIG_1".to_owned(),
                    value_from: Some(Box::new(v1::EnvVarSource {
                        file_key_ref: Some(Box::new(v1::FileKeySelector {
                            volume_name: "config".to_owned(),
                            path: "config.env".to_owned(),
                            key: "CONFIG_1".to_owned(),
                            optional: None,
                        })),
                        ..v1::EnvVarSource::default()
                    })),
                    ..v1::EnvVar::default()
                },
                v1::EnvVar {
                    name: "CONFIG_2".to_owned(),
                    value_from: Some(Box::new(v1::EnvVarSource {
                        file_key_ref: Some(Box::new(v1::FileKeySelector {
                            volume_name: "config".to_owned(),
                            path: "config.env".to_owned(),
                            key: "CONFIG_2".to_owned(),
                            optional: None,
                        })),
                        ..v1::EnvVarSource::default()
                    })),
                    ..v1::EnvVar::default()
                },
            ],
            ..v1::Container::default()
        };
        let mut vols = crate::volumes::PodVolumes::default();
        vols.paths.insert("config".to_owned(), vol_dir.clone());
        let env = resolve_env_with_service_and_volumes(
            &pod,
            &c,
            &img,
            &VolumeSources::default(),
            &PodRuntimeFacts::default(),
            &[],
            Some(&vols),
        )
        .unwrap();
        assert_eq!(
            env,
            vec![
                ("CONFIG_1".to_owned(), "value1".to_owned()),
                ("CONFIG_2".to_owned(), "line1\nline2".to_owned()),
            ]
        );

        // Symlinked intermediate directory escaping volume root must be rejected.
        #[cfg(unix)]
        {
            let outside = dir.path().join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(outside.join("secret.env"), "SECRET='leak'\n").unwrap();
            std::os::unix::fs::symlink(&outside, vol_dir.join("escape")).unwrap();
            let c_escape = v1::Container {
                name: "escape".to_owned(),
                env: vec![v1::EnvVar {
                    name: "SECRET".to_owned(),
                    value_from: Some(Box::new(v1::EnvVarSource {
                        file_key_ref: Some(Box::new(v1::FileKeySelector {
                            volume_name: "config".to_owned(),
                            path: "escape/secret.env".to_owned(),
                            key: "SECRET".to_owned(),
                            optional: None,
                        })),
                        ..v1::EnvVarSource::default()
                    })),
                    ..v1::EnvVar::default()
                }],
                ..v1::Container::default()
            };
            assert!(
                resolve_env_with_service_and_volumes(
                    &pod,
                    &c_escape,
                    &img,
                    &VolumeSources::default(),
                    &PodRuntimeFacts::default(),
                    &[],
                    Some(&vols),
                )
                .is_err(),
                "symlinked parent directory escaping volume root must fail"
            );
        }
    }
}
