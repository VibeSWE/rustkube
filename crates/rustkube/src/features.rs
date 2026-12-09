//! `rustkube features [-o json]`: capabilities of THIS binary that
//! installers and units depend on.
//!
//! Text output is one `NAME=true|false` line per feature, in a fixed
//! order, so scripts can test one with
//! `rustkube features | grep -qx 'runtime-detach-adopt=true'`.
//! `-o json` prints `{"ok":true,"features":{"NAME":BOOL,…}}`.
//!
//! The generated systemd unit ([`crate::service`]) picks its `KillMode`
//! from [`RUNTIME_DETACH_ADOPT`] of the same binary, so a unit is never
//! written with `KillMode=process` for a binary that cannot adopt the pods
//! a previous instance left running.

use std::io::Write;

use crate::json;

/// `true` once a normal server stop leaves pods running and the next
/// start adopts them (branch `t3/rt-detach-adopt`). That branch flips this
/// constant in the same change that implements it; until then a stop or
/// crash must take the whole runtime down (`KillMode=control-group`).
pub const RUNTIME_DETACH_ADOPT: bool = false;

/// Every reported feature, in output order.
pub const FEATURES: [(&str, bool); 4] = [
    // Normal stop keeps pods; the next start adopts them.
    ("runtime-detach-adopt", RUNTIME_DETACH_ADOPT),
    // The server calls `sd_notify(READY=1)` (unit `Type=notify`).
    ("sd-notify", false),
    // `rustkube install-service` writes the systemd unit(s).
    ("install-service", true),
    // `rustkube uninstall [--dry-run] [--keep-data]`.
    ("uninstall", true),
];

/// Usage of `rustkube features`.
pub const USAGE: &str = "\
usage: rustkube features [-o json]

Prints the capabilities of this binary that installers depend on, one
NAME=true|false line each (runtime-detach-adopt, sd-notify, install-service,
uninstall).
";

/// `true` when feature `name` is reported and enabled.
#[must_use]
pub fn enabled(name: &str) -> bool {
    FEATURES.iter().any(|&(n, on)| n == name && on)
}

/// Runs `rustkube features <args>`.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let as_json = crate::wants_json(args);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return crate::help(out, USAGE),
            "-o" | "--output" => {
                if it.next().is_none_or(|v| v != "json" && v != "text") {
                    return crate::usage_or_json(
                        out,
                        err,
                        as_json,
                        "features",
                        "-o takes json or text",
                        USAGE,
                    );
                }
            }
            "-o=json" | "--output=json" | "-o=text" | "--output=text" => {}
            other => {
                return crate::usage_or_json(
                    out,
                    err,
                    as_json,
                    "features",
                    &format!("unexpected argument {other:?}"),
                    USAGE,
                );
            }
        }
    }
    drop(out.write_all(render(as_json).as_bytes()));
    0
}

/// The `features` output (text or JSON), newline-terminated.
#[must_use]
pub fn render(as_json: bool) -> String {
    if as_json {
        let mut feats = json::Obj::new();
        for (name, on) in FEATURES {
            feats = feats.bool(name, on);
        }
        let o = json::Obj::new()
            .bool("ok", true)
            .raw("features", &feats.finish())
            .finish();
        return format!("{o}\n");
    }
    use core::fmt::Write as _;
    let mut s = String::new();
    for (name, on) in FEATURES {
        let _infallible = writeln!(s, "{name}={on}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_one_name_value_line_per_feature() {
        let text = render(false);
        assert_eq!(text.lines().count(), FEATURES.len());
        assert!(text.contains(&format!("runtime-detach-adopt={RUNTIME_DETACH_ADOPT}\n")));
        assert!(text.contains("install-service=true\n"));
        assert!(text.contains("uninstall=true\n"));
        // No sd_notify support in the server yet: units stay `Type=simple`.
        assert!(text.contains("sd-notify=false\n"));
        assert!(enabled("uninstall"));
        assert!(!enabled("no-such-feature"));
    }

    #[test]
    fn json_and_usage_errors() {
        let j = render(true);
        assert!(j.starts_with("{\"ok\":true,\"features\":{"), "{j}");
        assert!(j.contains("\"uninstall\":true"), "{j}");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&["--bogus".to_owned()], &mut out, &mut err), 2);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run(&["-o".to_owned(), "json".to_owned()], &mut out, &mut err),
            0
        );
        assert!(String::from_utf8_lossy(&out).contains("\"features\""));
    }
}
