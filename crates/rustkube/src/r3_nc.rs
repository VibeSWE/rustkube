//! DO NOT LAND: install-service r3 negative controls. Each test states the
//! r3 contract for one audit2 blocker against the r2 code and must FAIL on
//! it with "A2-<n> DEFECT".

use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::uninstall::{InstalledRoles, Role, choose_role};

fn worker(data_dir: &str) -> Mode {
    Mode::Agent(AgentJoin {
        server: "https://cp.example:6443".to_owned(),
        ca_cert: PathBuf::from("/root/ca.crt"),
        token_file: PathBuf::from(JOIN_TOKEN_FILE),
        node_name: "worker-1".to_owned(),
        data_dir: PathBuf::from(data_dir),
    })
}

#[test]
fn nc_a2_1_omitted_role_means_all() {
    let both = InstalledRoles {
        server: true,
        agent: true,
    };
    let r = choose_role(None, both);
    assert!(
        r == Ok(Role::All),
        "A2-1 DEFECT: an omitted --role on a two-role host is refused (the wrapper and \
         `uninstall --keep-data` rollback break): {r:?}"
    );
}

#[test]
fn nc_a2_2_nested_agent_root_is_refused() {
    let r = may_coexist(&worker("/var/lib/rustkube/agent"), SERVER_UNIT, Some(true));
    assert!(
        r.is_err(),
        "A2-2 DEFECT: an agent --data-dir inside the voter's /var/lib/rustkube is accepted"
    );
}

#[test]
fn nc_a2_3_overlay_voter_colocation_is_refused() {
    // The voter's config says `pod-network-backend: vxlan`; r2's check has
    // no input for it at all and accepts any `disable-agent: true` voter.
    let r = may_coexist(&worker(AGENT_DATA_DIR), SERVER_UNIT, Some(true));
    assert!(
        r.is_err(),
        "A2-3 DEFECT: a route-only voter on vxlan shares the host with a worker (two owners of \
         the overlay reply routes, rules and neighbours)"
    );
}

#[test]
fn nc_a2_5_server_config_comes_from_the_unit_env() {
    // The installed unit's EnvironmentFile sets RUSTKUBE_CONFIG to a config
    // whose server runs its own node (`single-node: true`), so co-location
    // must be refused. r2 reads only the installer's own environment and
    // the default config path, never the unit's env file.
    let seen = server_config().map(|c| c.disable_agent);
    assert!(
        seen == Some(false),
        "A2-5 DEFECT: the decision ignores the unit's RUSTKUBE_CONFIG (it saw disable_agent \
         {seen:?} from the installer's environment)"
    );
}

#[test]
fn nc_a2_6_units_outside_the_unit_dir_are_found() {
    let tmp = tempfile::tempdir().unwrap();
    let etc = tmp.path().join("etc");
    let run = tmp.path().join("run");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(&run).unwrap();
    // The voter's unit is loaded from /run/systemd/system (or a vendor dir).
    std::fs::write(run.join(SERVER_UNIT), "[Service]\nExecStart=/x server\n").unwrap();
    let seen = InstalledRoles::of(&etc);
    assert!(
        seen.server,
        "A2-6 DEFECT: a loaded unit outside --unit-dir is invisible ({seen:?})"
    );
}

#[test]
fn nc_a2_7_no_token_in_sudo_argv() {
    let readme = include_str!("../../../README.md");
    let script = include_str!("../../../install/install.sh");
    assert!(
        !readme.contains("sudo RUSTKUBE_JOIN_TOKEN=")
            && !script.contains("sudo RUSTKUBE_JOIN_TOKEN="),
        "A2-7 DEFECT: README/install.sh put the token in sudo's argv"
    );
}

#[test]
fn nc_a2_8_ca_copy_holds_only_certificates() {
    let tmp = tempfile::tempdir().unwrap();
    let ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig::default(),
        &rk_authn::SystemClock,
    )
    .unwrap();
    let label = ["PRIVATE", "KEY"].join(" ");
    let key = format!("-----BEGIN {label}-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END {label}-----\n");
    let src = tmp.path().join("combined.pem");
    std::fs::write(&src, format!("{}{key}", ca.cert_pem())).unwrap();
    let Mode::Agent(mut j) = worker(AGENT_DATA_DIR) else {
        unreachable!()
    };
    j.ca_cert = src;
    j.token_file = tmp.path().join("join-token");
    let (ca_dst, kc_dst) = (tmp.path().join("ca.crt"), tmp.path().join("kc"));
    let r = write_agent_files(&j, None, &ca_dst, &kc_dst);
    let copied = std::fs::read_to_string(&ca_dst).unwrap_or_default();
    assert!(
        r.is_err() && !copied.contains(&label),
        "A2-8 DEFECT: a CA file with a private key is accepted and copied verbatim \
         (copy holds the key: {})",
        copied.contains(&label)
    );
}

#[test]
fn nc_a2_9_runtime_path_rules_apply() {
    let r = render(&worker("/srv/./worker"), Path::new(DEFAULT_BIN), false);
    assert!(
        r.is_err(),
        "A2-9 DEFECT: --data-dir /srv/./worker is rendered into units the runtime refuses \
         (restart loop)"
    );
}

#[test]
fn nc_a2_10_token_file_mode_and_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("join-token");
    std::fs::write(&f, "abcdef.0123456789abcdef\n").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o700)).unwrap();
    let r = check_token_file(&f);
    assert!(
        r.is_err(),
        "A2-10 DEFECT: a 0700 (executable) token file is accepted, with no owner check: {r:?}"
    );
}
