use super::*;

#[test]
fn nonroot_mount_parents_ignore_service_umask() {
    use std::os::unix::fs::PermissionsExt;
    const CHILD: &str = "RK_LAUNCH_UMASK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // The test runner has other threads sharing the process umask.
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "launch::tests::umask::nonroot_mount_parents_ignore_service_umask",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("mount parent modes checked"));
        return;
    }
    let _old = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let base = scratch("umask");
    let root = open_dir(&base);
    std::fs::create_dir(base.join("private")).unwrap();
    set_container_umask();
    let path = Path::new("/var/run/secrets/kubernetes.io/serviceaccount");
    open_mount_target(root.as_fd(), path, true).unwrap();
    for part in path
        .strip_prefix("/")
        .unwrap()
        .ancestors()
        .filter(|p| !p.as_os_str().is_empty())
    {
        let mode = base.join(part).metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755, "{part:?}");
    }
    open_mount_target(root.as_fd(), Path::new("/private/new"), true).unwrap();
    let private = base
        .join("private")
        .metadata()
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(private & 0o777, 0o700);
    std::fs::remove_dir_all(base).unwrap();
    println!("mount parent modes checked");
}
