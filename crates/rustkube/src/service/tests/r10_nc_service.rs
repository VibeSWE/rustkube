//! DO-NOT-LAND: the r10 install-service defect tests (R9-8) on the r9
//! head, each expected to FAIL with its `R9-8 DEFECT` message.

use super::*;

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

/// R9-8: with `RUSTKUBE_CONFIG` naming a valid file, a missing or invalid
/// `--check-config` still fails. The r9 head ignores the stand-in then.
#[test]
fn nc_r9_8_check_config_is_validated_when_the_server_reads_another_file() {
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
}

/// R9-8: an undeterminable server configuration (unreadable env file)
/// refuses `--check-config` explicitly. The r9 head returns the bare read
/// error.
#[test]
fn nc_r9_8_an_undeterminable_server_config_refuses_the_check() {
    let c = configs();
    let units = render(&Mode::Server, Path::new(DEFAULT_BIN), true).unwrap();
    let r = own_server_input(
        &units,
        &|_: &Path| -> std::io::Result<String> { Err(std::io::ErrorKind::PermissionDenied.into()) },
        Some(&c.voter),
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
