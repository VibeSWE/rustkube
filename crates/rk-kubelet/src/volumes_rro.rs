//! Recursive read-only (`volumeMounts[].recursiveReadOnly`, KEP-3857)
//! resolution and forced-RO policy helpers for [`crate::volumes`].

use rk_api_core as v1;

use crate::error::{ErrorKind, Result, err};

/// Upstream `resolveRecursiveReadOnly` (`pkg/kubelet/kubelet_pods.go`;
/// `RecursiveReadOnlyMounts` is GA in v1.37): whether `vm` gets a
/// recursively read-only bind on a runtime handler that does
/// (`supports_rro`) or does not support one. `Enabled` on a handler without
/// support is an error (`CreateContainerConfigError`, F-287): it is never
/// weakened to a plain `ro` bind whose submounts stay writable.
///
/// # Errors
/// [`ErrorKind::Config`], with upstream's text.
pub fn resolve_recursive_read_only(vm: &v1::VolumeMount, supports_rro: bool) -> Result<bool> {
    let mode = match vm.recursive_read_only.as_deref() {
        None | Some("Disabled") => return Ok(false),
        Some(m) => m,
    };
    let refuse = |why: String| {
        Err(err(
            ErrorKind::Config,
            format!("failed to resolve recursive read-only mode: {why}"),
        ))
    };
    if !vm.read_only {
        return refuse(format!(
            "volume {:?} requested recursive read-only mode, but it is not read-only",
            vm.name
        ));
    }
    if let Some(p) = vm.mount_propagation.as_deref().filter(|p| *p != "None") {
        return refuse(format!(
            "volume {:?} requested recursive read-only mode, but it is not compatible with propagation {p:?}",
            vm.name
        ));
    }
    match mode {
        "IfPossible" => Ok(supports_rro),
        "Enabled" if supports_rro => Ok(true),
        "Enabled" => refuse(format!(
            "volume {:?} requested recursive read-only mode, but it is not supported by the runtime",
            vm.name
        )),
        other => refuse(format!("unknown recursive read-only mode {other:?}")),
    }
}

/// [`resolve_recursive_read_only`] for every `volumeMounts` entry of `c`.
///
/// # Errors
/// The first mount that cannot get the mode it requested.
pub fn check_recursive_read_only(c: &v1::Container, supports_rro: bool) -> Result<()> {
    for vm in &c.volume_mounts {
        resolve_recursive_read_only(vm, supports_rro)?;
    }
    Ok(())
}

/// Whether `vm` opts into non-recursive read-only enforcement on the runtime
/// (`Mount::non_recursive_read_only = true`).
///
/// Policy (Kubernetes KEP-3857 + RustKube F-287):
/// * Writable mounts (`!vm.read_only && !forced_ro`): `false` (never set on a
///   writable mount).
/// * Forced-RO / security-derived volumes (`forced_ro == true`: `secret`,
///   `configMap`, `downwardAPI`, `projected`, `image`, `csi.readOnly`,
///   read-only PV/PVC): `false` (always retains recursive read-only protection,
///   while still rejecting invalid explicit `recursiveReadOnly` settings).
/// * Ordinary read-only mounts (`vm.read_only && !forced_ro`):
///   * `Enabled`: `false` (recursive RO) when `supports_rro`, else error.
///   * `IfPossible`: `false` (recursive RO) when `supports_rro`, else `true`
///     (non-recursive RO).
///   * `Disabled` or unset: `true` (non-recursive RO).
///
/// # Errors
/// [`ErrorKind::Config`] when `vm.recursive_read_only` cannot be satisfied.
pub fn mount_non_recursive_read_only(
    vm: &v1::VolumeMount,
    forced_ro: bool,
    supports_rro: bool,
) -> Result<bool> {
    let rro = resolve_recursive_read_only(vm, supports_rro)?;
    let effective_ro = vm.read_only || forced_ro;
    Ok(effective_ro && !forced_ro && !rro)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use super::*;
    use crate::volumes::{PodVolumes, container_mounts, forced_read_only};

    fn vm(
        name: &str,
        path: &str,
        ro: bool,
        rro: Option<&str>,
        prop: Option<&str>,
    ) -> v1::VolumeMount {
        v1::VolumeMount {
            name: name.to_owned(),
            mount_path: path.to_owned(),
            read_only: ro,
            recursive_read_only: rro.map(str::to_owned),
            mount_propagation: prop.map(str::to_owned),
            ..v1::VolumeMount::default()
        }
    }

    #[test]
    fn policy_matrix_covers_rro_read_only_forced_ro_and_runtime_support() {
        // Ordinary (non-forced) volumes:
        // - writable: never non_recursive_read_only
        assert!(
            !mount_non_recursive_read_only(&vm("v", "/m", false, None, None), false, true).unwrap()
        );
        assert!(
            !mount_non_recursive_read_only(
                &vm("v", "/m", false, Some("Disabled"), None),
                false,
                true,
            )
            .unwrap()
        );
        // - ordinary readOnly + unset / Disabled -> opt into non-recursive RO
        for rro in [None, Some("Disabled")] {
            for supports_rro in [false, true] {
                assert!(
                    mount_non_recursive_read_only(
                        &vm("v", "/m", true, rro, None),
                        false,
                        supports_rro
                    )
                    .unwrap(),
                    "ordinary ro rro={rro:?} supports={supports_rro}"
                );
            }
        }
        // - IfPossible: recursive when supported, non-recursive when unsupported
        assert!(
            !mount_non_recursive_read_only(
                &vm("v", "/m", true, Some("IfPossible"), None),
                false,
                true
            )
            .unwrap()
        );
        assert!(
            mount_non_recursive_read_only(
                &vm("v", "/m", true, Some("IfPossible"), None),
                false,
                false
            )
            .unwrap()
        );
        // - Enabled: recursive when supported, error when unsupported
        assert!(
            !mount_non_recursive_read_only(
                &vm("v", "/m", true, Some("Enabled"), None),
                false,
                true
            )
            .unwrap()
        );
        assert_eq!(
            mount_non_recursive_read_only(
                &vm("v", "/m", true, Some("Enabled"), None),
                false,
                false
            )
            .unwrap_err()
            .kind(),
            ErrorKind::Config
        );

        // Forced-RO / security-derived volumes ALWAYS retain recursive RO
        // (non_recursive_read_only == false), regardless of readOnly/Disabled/None/IfPossible.
        for ro in [false, true] {
            for rro in [None, Some("Disabled")] {
                for supports_rro in [false, true] {
                    assert!(
                        !mount_non_recursive_read_only(
                            &vm("sec", "/s", ro, rro, None),
                            true,
                            supports_rro
                        )
                        .unwrap(),
                        "forced-ro ro={ro} rro={rro:?} supports={supports_rro}"
                    );
                }
            }
        }
        for supports_rro in [false, true] {
            assert!(
                !mount_non_recursive_read_only(
                    &vm("sec", "/s", true, Some("IfPossible"), None),
                    true,
                    supports_rro
                )
                .unwrap()
            );
        }
        assert!(
            !mount_non_recursive_read_only(
                &vm("sec", "/s", true, Some("Enabled"), None),
                true,
                true
            )
            .unwrap()
        );
        // Explicit invalid RRO still rejected even on forced-RO volumes.
        for bad in [
            vm("sec", "/s", false, Some("Enabled"), None),
            vm("sec", "/s", false, Some("IfPossible"), None),
            vm("sec", "/s", true, Some("Enabled"), Some("HostToContainer")),
            vm("sec", "/s", true, Some("Bogus"), None),
        ] {
            assert_eq!(
                mount_non_recursive_read_only(&bad, true, true)
                    .unwrap_err()
                    .kind(),
                ErrorKind::Config,
                "{bad:?}"
            );
        }
        assert_eq!(
            mount_non_recursive_read_only(
                &vm("sec", "/s", true, Some("Enabled"), None),
                true,
                false
            )
            .unwrap_err()
            .kind(),
            ErrorKind::Config
        );
    }

    fn sample_pod_and_volumes() -> (v1::Pod, PodVolumes) {
        let vol = |name: &str, volume_source: v1::VolumeSource| v1::Volume {
            name: name.to_owned(),
            volume_source,
        };
        let pod = v1::Pod {
            spec: v1::PodSpec {
                volumes: vec![
                    vol(
                        "empty",
                        v1::VolumeSource {
                            empty_dir: Some(Box::default()),
                            ..v1::VolumeSource::default()
                        },
                    ),
                    vol(
                        "host",
                        v1::VolumeSource {
                            host_path: Some(Box::new(v1::HostPathVolumeSource {
                                path: "/tmp".to_owned(),
                                type_: None,
                            })),
                            ..v1::VolumeSource::default()
                        },
                    ),
                    vol(
                        "sec",
                        v1::VolumeSource {
                            secret: Some(Box::default()),
                            ..v1::VolumeSource::default()
                        },
                    ),
                    vol(
                        "cfg",
                        v1::VolumeSource {
                            config_map: Some(Box::default()),
                            ..v1::VolumeSource::default()
                        },
                    ),
                    vol(
                        "down",
                        v1::VolumeSource {
                            downward_api: Some(Box::default()),
                            ..v1::VolumeSource::default()
                        },
                    ),
                    vol(
                        "proj",
                        v1::VolumeSource {
                            projected: Some(Box::default()),
                            ..v1::VolumeSource::default()
                        },
                    ),
                    vol(
                        "img",
                        v1::VolumeSource {
                            image: Some(Box::default()),
                            ..v1::VolumeSource::default()
                        },
                    ),
                    vol(
                        "ro-pvc",
                        v1::VolumeSource {
                            persistent_volume_claim: Some(Box::new(
                                v1::PersistentVolumeClaimVolumeSource {
                                    claim_name: "c".to_owned(),
                                    read_only: true,
                                },
                            )),
                            ..v1::VolumeSource::default()
                        },
                    ),
                ],
                ..v1::PodSpec::default()
            },
            ..v1::Pod::default()
        };
        let mut vols = PodVolumes::default();
        for name in [
            "empty", "host", "sec", "cfg", "down", "proj", "img", "ro-pvc",
        ] {
            vols.paths
                .insert(name.to_owned(), PathBuf::from(format!("/v/{name}")));
        }
        vols.host_paths.insert("host".to_owned());
        vols.images.insert("img".to_owned());
        vols.read_only.insert("ro-pvc".to_owned());
        (pod, vols)
    }

    #[test]
    fn container_mounts_distinguish_ordinary_volumes_from_forced_ro_and_image_volumes() {
        let (pod, vols) = sample_pod_and_volumes();
        let forced = forced_read_only(&pod);

        let c = v1::Container {
            volume_mounts: vec![
                vm("empty", "/e-rro", true, Some("Enabled"), Some("None")),
                vm("empty", "/e-ifp", true, Some("IfPossible"), None),
                vm("empty", "/e-dis", true, Some("Disabled"), None),
                vm("empty", "/e-ro", true, None, None),
                vm("empty", "/e-rw", false, None, None),
                vm("host", "/h-ro", true, None, None),
                vm(
                    "host",
                    "/h-dis",
                    true,
                    Some("Disabled"),
                    Some("HostToContainer"),
                ),
                vm("host", "/h-rro", true, Some("Enabled"), None),
                vm("sec", "/sec-ro", true, None, None),
                vm("cfg", "/cfg-dis", true, Some("Disabled"), None),
                vm("down", "/down-rw", false, None, None),
                vm("proj", "/proj-ro", true, Some("Disabled"), None),
                vm("img", "/img-dis", true, Some("Disabled"), None),
                vm("ro-pvc", "/pvc-ro", true, None, None),
            ],
            ..v1::Container::default()
        };

        let mounts = container_mounts(&c, &vols, &forced, false, true, &str::to_owned)
            .expect("supports_rro=true");
        let got: Vec<(&str, bool, bool)> = mounts
            .iter()
            .map(|m| {
                (
                    m.container_path.as_str(),
                    m.read_only,
                    m.non_recursive_read_only,
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("/e-rro", true, false),
                ("/e-ifp", true, false),
                ("/e-dis", true, true),
                ("/e-ro", true, true),
                ("/e-rw", false, false),
                ("/h-ro", true, true),
                ("/h-dis", true, true),
                ("/h-rro", true, false),
                ("/sec-ro", true, false),
                ("/cfg-dis", true, false),
                ("/down-rw", true, false),
                ("/proj-ro", true, false),
                ("/img-dis", true, false),
                ("/pvc-ro", true, false),
            ]
        );

        // Even without `forced` passed in, `vols.images` and `vols.read_only`
        // still keep recursive RO (fail closed).
        let img_c = v1::Container {
            volume_mounts: vec![
                vm("img", "/img", true, Some("Disabled"), None),
                vm("ro-pvc", "/pvc", true, Some("Disabled"), None),
                vm("empty", "/ifp", true, Some("IfPossible"), None),
            ],
            ..v1::Container::default()
        };
        let unsupported = container_mounts(
            &img_c,
            &vols,
            &BTreeSet::new(),
            false,
            false,
            &str::to_owned,
        )
        .expect("supports_rro=false");
        let got_unsup: Vec<(&str, bool, bool)> = unsupported
            .iter()
            .map(|m| {
                (
                    m.container_path.as_str(),
                    m.read_only,
                    m.non_recursive_read_only,
                )
            })
            .collect();
        assert_eq!(
            got_unsup,
            vec![
                ("/img", true, false),
                ("/pvc", true, false),
                ("/ifp", true, true),
            ]
        );
    }
}
