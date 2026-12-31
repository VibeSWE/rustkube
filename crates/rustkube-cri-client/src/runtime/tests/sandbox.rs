//! Sandbox options sent to the runtime.

use super::*;

#[test]
fn user_namespace_round_trips_and_reaches_namespace_options() {
    let m = UserNamespaceMapping {
        uids: vec![IdMapping {
            host_id: 65_536,
            container_id: 0,
            length: 65_536,
        }],
        gids: vec![IdMapping {
            host_id: 131_072,
            container_id: 0,
            length: 65_536,
        }],
    };
    let enc = encode_user_namespace(&m);
    assert_eq!(enc, "uids=0:65536:65536;gids=0:131072:65536");
    assert_eq!(decode_user_namespace(&enc), Some(m.clone()));
    for bad in [
        "",
        "uids=0:1:1",
        "uids=x:1:1;gids=0:1:1",
        "gids=0:1:1;uids=0:1:1",
    ] {
        assert_eq!(decode_user_namespace(bad), None, "{bad:?}");
    }
    let cfg = SandboxConfig {
        user_namespace: Some(m),
        ..SandboxConfig::default()
    };
    let ns = pod_namespace_options(&cfg).userns_options.expect("userns");
    assert_eq!(ns.mode, NamespaceMode::Pod as i32);
    assert_eq!(
        (
            ns.uids.first().map(|u| u.host_id),
            ns.gids.first().map(|g| g.host_id)
        ),
        (Some(65_536), Some(131_072))
    );
    assert!(
        pod_namespace_options(&SandboxConfig::default())
            .userns_options
            .is_none()
    );
}

#[test]
fn cgroup_parent_follows_the_runtime_cgroup_driver() {
    use crate::proto::LinuxRuntimeConfiguration;

    let resp = |d: Option<i32>| RuntimeConfigResponse {
        linux: d.map(|cgroup_driver| LinuxRuntimeConfiguration { cgroup_driver }),
    };
    assert_eq!(
        cgroup_parent_for_runtime_config(resp(Some(0))),
        Ok("kubepods.slice")
    );
    assert_eq!(cgroup_parent_for_runtime_config(resp(Some(1))), Ok(""));
    assert_eq!(cgroup_parent_for_runtime_config(resp(None)), Ok(""));
    assert_eq!(cgroup_parent_for_runtime_config(resp(Some(9))), Err(9));
    // containerd `getCgroupsPath`: a parent whose base ends in `.slice`
    // becomes `<base>:cri-containerd:<id>` (runc's systemd form).
    assert!(
        std::path::Path::new(SYSTEMD_DEFAULT_CGROUP_PARENT)
            .file_name()
            .and_then(|b| b.to_str())
            .is_some_and(|b| b.ends_with(".slice") && !b.contains('/'))
    );
}
