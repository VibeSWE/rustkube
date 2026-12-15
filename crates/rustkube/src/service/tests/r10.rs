//! F-324 r10 install-service tests (R9-7, R9-8); the R9-8 ones fail on
//! the r9 head with their own `R9-8 DEFECT` message.

use super::*;

/// A lone server install's [`check_host`] with `server_env` as the
/// server unit's env file and `check_config` as `--check-config`.
fn lone(server_env: Option<&str>, check_config: &Path) -> Result<(), String> {
    let units = render(&Mode::Server, Path::new(DEFAULT_BIN), true).unwrap();
    let none = hostroles::Roles::default();
    let etc = Path::new(DEFAULT_UNIT_DIR);
    check_with(
        &Mode::Server,
        &units,
        &none,
        (server_env, None),
        etc,
        Some(check_config),
    )
}

/// F-324 R9-8 proof hint: with `RUSTKUBE_CONFIG` naming a valid file,
/// `--check-config` naming a missing file, or one with an unknown
/// setting, still fails, naming that file: the supplied file is always
/// read and parsed.
#[test]
fn r9_8_check_config_is_validated_when_the_server_reads_another_file() {
    let c = configs();
    let env = format!("RUSTKUBE_CONFIG={}\n", c.voter.display());
    let missing = c.voter.with_file_name("missing.yaml");
    let bad = c.voter.with_file_name("bad.yaml");
    std::fs::write(&bad, "no-such-flag: 1\n").unwrap();
    for (case, stand_in, want) in [
        ("missing", &missing, "missing.yaml"),
        ("an unknown setting", &bad, "no-such-flag"),
    ] {
        let r = lone(Some(&env), stand_in);
        assert!(
            r.as_ref().is_err_and(|e| e.contains(want)),
            "R9-8 DEFECT (--check-config {case}): it was not validated because the server unit \
             names another configuration: {r:?}"
        );
    }
    // The file the server reads is checked too.
    let elsewhere = format!("RUSTKUBE_CONFIG={}\n", missing.display());
    let r = lone(Some(&elsewhere), &c.voter);
    assert!(r.is_err_and(|e| e.contains("missing.yaml")));
    lone(Some(&env), &c.voter).unwrap();
}

/// F-324 R9-8: when the configuration the server would read cannot be
/// determined (its env file is unreadable), `--check-config` refuses the
/// check explicitly.
#[test]
fn r9_8_an_undeterminable_server_config_refuses_the_check() {
    let c = configs();
    let units = render(&Mode::Server, Path::new(DEFAULT_BIN), true).unwrap();
    let r = own_server_input(
        &units,
        &|_: &Path| -> std::io::Result<String> { Err(std::io::ErrorKind::PermissionDenied.into()) },
        Some(&c.voter),
        None,
    );
    assert!(
        r.as_ref().is_err_and(|e| e.contains("cannot be determined")
            && e.contains("--check-config")
            && e.contains("refused")),
        "R9-8 DEFECT: --check-config with an undeterminable server configuration was not \
         refused as such: {:?}",
        r.map(|_| ())
    );
}

/// F-324 R9-7: `--config` takes only the server's configuration file,
/// for a server install; `--enable-agent-join` goes with it.
#[test]
fn r9_7_config_and_agent_join_flags_are_server_install_flags() {
    let s = |a: &[&str]| a.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let a = parse(&s(&[
        "--config",
        CONFIG_FILE,
        "--enable-agent-join",
        "--check",
    ]))
    .unwrap()
    .unwrap();
    assert!(a.enable_agent_join && a.config.as_deref() == Some(Path::new(CONFIG_FILE)));
    for (args, want) in [
        (&["--enable-agent-join"][..], "goes with --config"),
        (&["--config", "/srv/c.yaml"][..], CONFIG_FILE),
        (&["--config", CONFIG_FILE, "--print"][..], "server install"),
        (
            &[
                "--config",
                CONFIG_FILE,
                "--check",
                "--check-config",
                "/c.yaml",
            ][..],
            "server install",
        ),
    ] {
        let e = parse(&s(args)).err().unwrap();
        assert!(e.contains(want), "{args:?}: {e}");
    }
}

/// F-324 R9-7: the bytes `--config` prepared (read, then edited) are what
/// is validated, never the file again; an agent-join edit that would not
/// reach the server (its unit names another configuration) is refused.
#[test]
fn r9_7_the_prepared_bytes_are_validated() {
    let c = configs();
    let units = render(&Mode::Server, Path::new(DEFAULT_BIN), true).unwrap();
    let no_env = |_: &Path| -> std::io::Result<String> { Err(std::io::ErrorKind::NotFound.into()) };
    let absent = c.voter.with_file_name("absent.yaml");
    let p = crate::serverconfig::prepare(&absent, true).unwrap();
    let input = own_server_input(&units, &no_env, None, Some(&p)).unwrap();
    let cmd = input.command().unwrap();
    assert!(agent_join_enabled(&cmd));
    let mut bad = crate::serverconfig::prepare(&absent, false).unwrap();
    bad.text.push_str("no-such-flag: 1\n");
    let e = own_server_input(&units, &no_env, None, Some(&bad)).unwrap_err();
    assert!(e.contains("--config") && e.contains("no-such-flag"), "{e}");
    let env = format!("RUSTKUBE_CONFIG={}\n", c.voter.display());
    let named = |q: &Path| -> std::io::Result<String> {
        if q == Path::new(ENV_FILE) {
            Ok(env.clone())
        } else {
            Err(std::io::ErrorKind::NotFound.into())
        }
    };
    let e = own_server_input(&units, &named, None, Some(&p)).unwrap_err();
    assert!(
        e.contains("--enable-agent-join") && e.contains("RUSTKUBE_CONFIG"),
        "{e}"
    );
    let plain = crate::serverconfig::prepare(&absent, false).unwrap();
    let input = own_server_input(&units, &named, None, Some(&plain)).unwrap();
    assert_eq!(
        input.config.map(|(path, _)| path),
        Some(c.voter.clone()),
        "the configuration the server reads is the result"
    );
}
