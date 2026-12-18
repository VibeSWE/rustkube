use super::*;

#[test]
fn anonymous_auth_tracks_explicit_override() {
    let Command::RunSingleNode(default_cfg) = parse_args(["server"]).unwrap() else {
        panic!("expected RunSingleNode");
    };
    assert!(!default_cfg.auth_audit_files.anonymous_auth_explicit);

    let Command::RunSingleNode(explicit_true) =
        parse_args(["server", "--anonymous-auth=true"]).unwrap()
    else {
        panic!("expected RunSingleNode");
    };
    assert!(explicit_true.anonymous_auth);
    assert!(explicit_true.auth_audit_files.anonymous_auth_explicit);

    let Command::RunSingleNode(explicit_false) =
        parse_args(["server", "--anonymous-auth=false"]).unwrap()
    else {
        panic!("expected RunSingleNode");
    };
    assert!(!explicit_false.anonymous_auth);
    assert!(explicit_false.auth_audit_files.anonymous_auth_explicit);
}

#[test]
fn auth_audit_and_encryption_flags_are_documented() {
    let docs = documented_flags();
    for flag in [
        "--audit-policy-file",
        "--audit-webhook-config-file",
        "--authentication-config",
        "--authentication-token-webhook-config-file",
        "--authorization-config",
        "--authorization-webhook-config-file",
        "--encryption-provider-config",
    ] {
        assert!(
            docs.contains(&flag),
            "{flag} must appear in USAGE / documented_flags()"
        );
    }
    assert!(
        USAGE.contains("Node, RBAC, Webhook"),
        "--authorization-mode help text must list Webhook"
    );
}

#[test]
fn all_parsed_flags_are_documented_or_hidden() {
    let src = include_str!("../../cli.rs");
    let prod = src
        .split("\nmod tests")
        .next()
        .expect("cli.rs contains `mod tests`");
    // Extract `"--<flag>"` literals from parser match arms (skip trailing-dash
    // prefixes like `"--lb-"` used in `starts_with` checks).
    let mut parsed = std::collections::BTreeSet::new();
    let bytes = prod.as_bytes();
    let mut i = 0;
    while i + 4 < bytes.len() {
        if bytes[i] == b'"' && bytes[i + 1] == b'-' && bytes[i + 2] == b'-' {
            let start = i + 1;
            let mut j = start + 2;
            while j < bytes.len()
                && (bytes[j].is_ascii_lowercase() || bytes[j].is_ascii_digit() || bytes[j] == b'-')
            {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' && j > start + 2 && bytes[j - 1] != b'-' {
                parsed.insert(&prod[start..j]);
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    let known = known_flags();
    let usage_section = prod
        .split("pub const HIDDEN_FLAGS")
        .next()
        .expect("cli.rs contains HIDDEN_FLAGS");
    let missing: Vec<&str> = parsed
        .into_iter()
        .filter(|flag| !known.contains(flag) && !usage_section.contains(flag))
        .collect();
    assert!(
        missing.is_empty(),
        "parsed server CLI flags missing from USAGE and HIDDEN_FLAGS: {missing:?}"
    );
}

#[test]
fn all_auth_audit_config_fields_are_read_in_production_code() {
    let config_src = include_str!("../../config.rs");
    let struct_body = config_src
        .split("pub struct AuthAuditFilePaths {")
        .nth(1)
        .expect("AuthAuditFilePaths struct exists in config.rs")
        .split("\n}")
        .next()
        .expect("AuthAuditFilePaths struct terminates");
    let fields: Vec<&str> = struct_body
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let rest = trimmed.strip_prefix("pub ")?;
            Some(rest.split(':').next()?.trim())
        })
        .collect();
    assert!(
        !fields.is_empty(),
        "expected pub fields in AuthAuditFilePaths"
    );

    // Every field must be referenced in production server/authz/external_auth code
    // (not just written by cli.rs and declared in config.rs). Strip whitespace so
    // multiline rustfmt chains like `.auth_audit_files\n.field` still match.
    let compact = |src: &str| -> String { src.chars().filter(|c| !c.is_whitespace()).collect() };
    let consumers = [
        compact(
            include_str!("../../server.rs")
                .split("\n#[cfg(test)]\nmod tests")
                .next()
                .unwrap_or(""),
        ),
        compact(
            include_str!("../../authz.rs")
                .split("\n#[cfg(test)]\nmod tests")
                .next()
                .unwrap_or(""),
        ),
        compact(
            include_str!("../../external_auth.rs")
                .split("\n#[cfg(test)]")
                .next()
                .unwrap_or(""),
        ),
    ];
    let unread: Vec<&str> = fields
        .into_iter()
        .filter(|field| {
            let needle = format!("auth_audit_files.{field}");
            !consumers.iter().any(|src| src.contains(&needle))
        })
        .collect();
    assert!(
        unread.is_empty(),
        "AuthAuditFilePaths fields never read in production code: {unread:?}"
    );
}

#[test]
fn suggest_flag_never_reveals_hidden_flags() {
    for &hidden in HIDDEN_FLAGS {
        assert_eq!(suggest_flag(hidden), None, "exact match leaked {hidden}");
        if hidden.len() > 2 {
            let mut typo = hidden.to_owned();
            typo.pop();
            assert_ne!(
                suggest_flag(&typo),
                Some(hidden),
                "prefix typo leaked {hidden}"
            );
        }
    }
}
