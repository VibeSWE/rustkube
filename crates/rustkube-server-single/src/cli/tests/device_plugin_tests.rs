use super::*;

#[test]
fn device_plugin_dir_defaults_to_upstream_and_empty_turns_it_off() {
    let dir = tempfile::TempDir::new().unwrap();
    let parse_cfg = |yaml: &str, extra: &[&str]| {
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, yaml).unwrap();
        let path = path.to_str().unwrap().to_owned();
        let mut v = vec!["server", "--config", path.as_str(), "--single-node"];
        v.extend_from_slice(extra);
        match parse_args(v).unwrap() {
            Command::RunSingleNode(cfg) => cfg,
            _ => panic!("expected RunSingleNode"),
        }
    };
    let dp = |p: &str| Some(PathBuf::from(p));
    assert_eq!(
        parse_cfg("", &[]).device_plugin_dir,
        dp("/var/lib/kubelet/device-plugins")
    );
    assert_eq!(
        parse_cfg("", &["--device-plugin-dir", "/run/dp"]).device_plugin_dir,
        dp("/run/dp")
    );
    assert_eq!(
        parse_cfg("", &["--device-plugin-dir="]).device_plugin_dir,
        None
    );
    assert_eq!(
        parse_cfg("device-plugin-dir: /srv/dp\n", &[]).device_plugin_dir,
        dp("/srv/dp")
    );
    assert_eq!(
        parse_cfg("device-plugin-dir: \"\"\n", &[]).device_plugin_dir,
        None
    );
    // The command line comes after the file, so it wins.
    assert_eq!(
        parse_cfg("device-plugin-dir: \"\"\n", &["--device-plugin-dir=/x"]).device_plugin_dir,
        dp("/x")
    );
    assert!(!parse_cfg("", &[]).clear_device_plugin_sockets);
    assert!(parse_cfg("", &["--clear-device-plugin-sockets"]).clear_device_plugin_sockets);
    assert!(!parse_cfg("", &["--clear-device-plugin-sockets=false"]).clear_device_plugin_sockets);
    assert!(USAGE.contains("--clear-device-plugin-sockets"));
}
