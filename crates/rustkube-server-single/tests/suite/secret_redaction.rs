//! F-108 (rc2 review #11): an invalid URL-bearing setting with a credential
//! in userinfo or query, from argv OR a private `--config` YAML file, must
//! fail with a diagnostic that names the field but never echoes the
//! credential: not in text or JSON (`error`, every `errors[]` member, cause,
//! fix, `fix_args`), not on stdout or stderr. Drives the real binary.

use std::path::Path;
use std::process::{Command, Stdio};

use tempfile::TempDir;

/// Unique canary; must never appear in any output byte.
const CANARY: &str = "RKCANARY-7f3a";

/// One rejected setting: config key (= flag name without `--`), its values
/// (repeated for list-valued flags), and the text the error must contain.
struct Case {
    key: &'static str,
    values: Vec<String>,
    names: &'static str,
}

fn cases() -> Vec<Case> {
    let c = CANARY;
    let one = |key, v: String, names| Case {
        key,
        values: vec![v],
        names,
    };
    vec![
        one(
            "insecure-registry",
            format!("https://user:{c}@reg.example:5000"),
            "--insecure-registry",
        ),
        one(
            "insecure-registry",
            format!("user:{c}@reg.example:5000"),
            "--insecure-registry",
        ),
        one(
            "insecure-registry",
            format!("{c}@reg.example"),
            "--insecure-registry",
        ),
        one(
            "insecure-registry",
            format!("reg.example/v2?token={c}"),
            "--insecure-registry",
        ),
        one(
            "service-account-issuer",
            format!("https://u:{c}@issuer.example/%ZZ"),
            "--service-account-issuer",
        ),
        Case {
            key: "service-account-issuer",
            values: vec![format!("https://{c}@issuer.example"); 2],
            names: "service-account-issuer",
        },
        one(
            "service-account-jwks-uri",
            format!("http://u:{c}@keys.example/jwks?t={c}"),
            "--service-account-jwks-uri",
        ),
        one(
            "initial-cluster",
            format!("1=u:{c}@127.0.0.1:7001"),
            "--initial-cluster",
        ),
        one(
            "initial-cluster",
            format!("1={c}@127.0.0.1:7001"),
            "--initial-cluster",
        ),
        // Backstop: a flag whose generic error echoes any value.
        one(
            "proxy-mode",
            format!("https://u:{c}@proxy.example"),
            "--proxy-mode",
        ),
        // Control: bootstrap tokens were never echoed (keep it that way).
        one(
            "bootstrap-token",
            CANARY.to_ascii_lowercase(),
            "--bootstrap-token",
        ),
    ]
}

/// Runs the server binary with `args` and returns (exit code, stdout+stderr).
fn run(args: &[String]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
        .args(args)
        .env_remove("RUSTKUBE_CONFIG")
        .env_remove("RUSTKUBE_ERROR_FORMAT")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn base(config: &Path, format: &str) -> Vec<String> {
    [
        "server",
        "--single-node",
        "--fake-runtime",
        "--ephemeral",
        "--error-format",
        format,
        "--config",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .chain([config.display().to_string()])
    .collect()
}

fn check(label: &str, case: &Case, format: &str, args: &[String]) {
    let (code, stdout, stderr) = run(args);
    let lower = CANARY.to_ascii_lowercase();
    for (stream, text) in [("stdout", &stdout), ("stderr", &stderr)] {
        assert!(
            !text.contains(CANARY) && !text.contains(&lower),
            "{label} {} ({format}): canary leaked on {stream}:\n{text}",
            case.key
        );
    }
    assert_eq!(code, Some(2), "{label} {} ({format}): {stderr}", case.key);
    assert!(
        stderr.contains(case.names),
        "{label} {} ({format}): error must name the field:\n{stderr}",
        case.key
    );
    if format == "json" {
        let v: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
        assert_eq!(v["ok"], false, "{stderr}");
        let errors = v["errors"].as_array().unwrap();
        assert!(!errors.is_empty(), "{stderr}");
        for e in errors.iter().chain([&v["error"]]) {
            assert!(
                e["message"].as_str().unwrap().contains(case.names),
                "{label} {}: {e}",
                case.key
            );
        }
    }
}

#[test]
fn f108_cli_flag_credentials_never_echoed() {
    let dir = TempDir::new().unwrap();
    let empty = dir.path().join("empty.yaml");
    std::fs::write(&empty, "").unwrap();
    for case in cases() {
        for format in ["text", "json"] {
            let mut args = base(&empty, format);
            for v in &case.values {
                args.push(format!("--{}={v}", case.key));
            }
            check("cli", &case, format, &args);
        }
    }
    // A stray positional URL is echoed as an unrecognized flag: redacted too.
    for format in ["text", "json"] {
        let mut args = base(&empty, format);
        args.push(format!("https://u:{CANARY}@stray.example"));
        let (code, stdout, stderr) = run(&args);
        assert_eq!(code, Some(2), "{stderr}");
        assert!(
            !stdout.contains(CANARY) && !stderr.contains(CANARY),
            "{stderr}"
        );
        assert!(stderr.contains("REDACTED@stray.example"), "{stderr}");
    }
}

#[test]
fn f108_private_config_file_credentials_never_echoed() {
    use std::fmt::Write as _;
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TempDir::new().unwrap();
    for (i, case) in cases().iter().enumerate() {
        let path = dir.path().join(format!("c{i}.yaml"));
        let mut yaml = format!("{}:\n", case.key);
        for v in &case.values {
            writeln!(yaml, "  - \"{v}\"").unwrap();
        }
        std::fs::write(&path, yaml).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        for format in ["text", "json"] {
            check("yaml", case, format, &base(&path, format));
        }
    }
}
