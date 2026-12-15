//! Credential redaction for values echoed into startup diagnostics (F-108).
//!
//! A private `--config` file (or argv) may carry a credential in URL
//! userinfo (`https://user:SECRET@host`, schemeless `user:SECRET@host`,
//! `TOKEN@host`) or a query (`?token=SECRET`). Diagnostics name the field and
//! the allowed format, and echo the value only through [`redact_value`].
//! [`redact_text`] is the backstop every rendered diagnostic and every
//! server stderr line goes through ([`crate::diagnose::render`],
//! `entry::write_stderr`), so a value echoed by any other message is
//! scrubbed too.

use std::borrow::Cow;

/// Replaces a redacted credential (URL userinfo or query).
pub const REDACTED: &str = "REDACTED";

/// `value` with the UNION of its possible URL userinfo (everything before the
/// last `@` after an optional `scheme://`; a password may itself contain `@`,
/// `/`, `?` or `#`) and query (everything after the first `?`) replaced by
/// [`REDACTED`], for echoing ONE config value in an error. When the first `?`
/// comes before the last `@` (an `@` inside the query, or a `?` inside the
/// password) the two overlap and everything after `scheme://` is redacted
/// (F-174: `https://h/p?e=a@b&token=SECRET` never keeps `token=SECRET`).
/// Borrowed when nothing is redacted; idempotent.
#[must_use]
pub fn redact_value(value: &str) -> Cow<'_, str> {
    let (scheme, rest) = match value.find("://") {
        Some(i) => value.split_at(i + 3),
        None => ("", value),
    };
    let (at, q) = (rest.rfind('@'), rest.find('?'));
    if at.is_none() && q.is_none() {
        return Cow::Borrowed(value);
    }
    let mut out = String::with_capacity(value.len());
    out.push_str(scheme);
    if matches!((at, q), (Some(at), Some(q)) if q < at) {
        out.push_str(REDACTED);
        return Cow::Owned(out);
    }
    let host_start = at.map_or(0, |at| at + 1);
    let host_end = q.unwrap_or(rest.len());
    if at.is_some() {
        out.push_str(REDACTED);
        out.push('@');
    }
    out.push_str(rest.get(host_start..host_end).unwrap_or(""));
    if q.is_some() {
        out.push('?');
        out.push_str(REDACTED);
    }
    Cow::Owned(out)
}

/// Whether `tok` (one whitespace/quote-delimited word of a message) looks
/// like a credential-bearing URL: `scheme://…@…` or `scheme://…?…`, a
/// schemeless `user:password@host`, or (F-174) a schemeless query URL
/// `host[/path]?key=value` (a `.`, `/` or `:` before the first `?` and an
/// `=` after it), whatever `@` the query holds.
fn is_secret_bearing(tok: &str) -> bool {
    let at = tok.rfind('@');
    if tok.contains("://") {
        return at.is_some() || tok.contains('?');
    }
    if tok
        .split_once('?')
        .is_some_and(|(before, after)| before.contains(['.', '/', ':']) && after.contains('='))
    {
        return true;
    }
    at.and_then(|at| tok.get(..at))
        .is_some_and(|u| u.contains(':'))
}

/// Ends a word: whitespace, a quote not escaped by `\` (so Debug- and
/// JSON-escaped values stay one word), or punctuation that brackets values.
fn is_word_boundary(c: char, prev: Option<char>) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '\'' | '`' | ',' | '(' | ')' | '[' | ']' | '<' | '>' | '{' | '}'
        )
        || (c == '"' && prev != Some('\\'))
}

/// `msg` with every credential-bearing URL word ([`is_secret_bearing`])
/// passed through [`redact_value`]. Borrowed when nothing is redacted.
#[must_use]
pub fn redact_text(msg: &str) -> Cow<'_, str> {
    if !msg.contains('@') && !msg.contains("://") && !msg.contains('?') {
        return Cow::Borrowed(msg);
    }
    let mut out = String::with_capacity(msg.len());
    let mut changed = false;
    let mut word_start = 0usize;
    let mut prev = None;
    let mut flush = |out: &mut String, word: &str| {
        if is_secret_bearing(word) {
            let r = redact_value(word);
            changed |= matches!(r, Cow::Owned(ref s) if s != word);
            out.push_str(&r);
        } else {
            out.push_str(word);
        }
    };
    for (i, c) in msg.char_indices() {
        if is_word_boundary(c, prev) {
            flush(&mut out, msg.get(word_start..i).unwrap_or(""));
            out.push(c);
            word_start = i + c.len_utf8();
        }
        prev = Some(c);
    }
    flush(&mut out, msg.get(word_start..).unwrap_or(""));
    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(msg)
    }
}

/// `msg` (an error some other crate formatted around `value`) with `value`
/// replaced by [`redact_value`]`(value)`, then [`redact_text`].
#[must_use]
pub fn scrub(msg: &str, value: &str) -> String {
    let redacted = redact_value(value);
    let msg = if value.is_empty() || redacted == value {
        Cow::Borrowed(msg)
    } else {
        Cow::Owned(msg.replace(value, &redacted))
    };
    redact_text(&msg).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: &str = "RKCANARY-7f3a";

    #[test]
    fn redact_value_strips_userinfo_and_query_keeps_host() {
        for (input, want) in [
            (
                "https://user:RKCANARY-7f3a@reg.example:5000/v2",
                "https://REDACTED@reg.example:5000/v2",
            ),
            (
                "https://RKCANARY-7f3a@reg.example",
                "https://REDACTED@reg.example",
            ),
            (
                "user:RKCANARY-7f3a@reg.example:5000",
                "REDACTED@reg.example:5000",
            ),
            ("RKCANARY-7f3a@reg.example", "REDACTED@reg.example"),
            ("https://u:p/RKCANARY-7f3a@h", "https://REDACTED@h"),
            ("https://u:a@RKCANARY-7f3a@h", "https://REDACTED@h"),
            (
                "https://keys.example/jwks?token=RKCANARY-7f3a",
                "https://keys.example/jwks?REDACTED",
            ),
            (
                "https://u:RKCANARY-7f3a@h/x?t=RKCANARY-7f3a",
                "https://REDACTED@h/x?REDACTED",
            ),
        ] {
            let got = redact_value(input);
            assert_eq!(got, want, "{want}");
            assert!(!got.contains(C));
            assert_eq!(redact_value(&got), got, "idempotent");
        }
        for plain in [
            "reg.example:5000",
            "https://a.example/x",
            "legacy-cluster",
            "",
        ] {
            assert!(matches!(redact_value(plain), Cow::Borrowed(_)), "{plain}");
        }
    }

    #[test]
    fn redact_text_scrubs_debug_and_json_escaped_urls() {
        let m = format!(
            "--insecure-registry {:?} must be a bare host[:port]",
            "https://u:RKCANARY-7f3a@r.example"
        );
        let r = redact_text(&m);
        assert!(!r.contains(C), "{r}");
        assert!(
            r.contains("--insecure-registry \"https://REDACTED@r.example\""),
            "{r}"
        );
        let json =
            serde_json::json!({ "message": m, "fix_args": ["--x=u:RKCANARY-7f3a@h"] }).to_string();
        let r = redact_text(&json);
        assert!(!r.contains(C), "{r}");
        // A quote inside the secret is Debug-escaped and stays in one word.
        let m = format!("bad {:?}", "https://u:RKC\"ANARY-7f3a@h");
        assert!(!redact_text(&m).contains("ANARY-7f3a"), "{m}");
    }

    /// F-174 (Savant S-2): an `@` inside the query used to end the userinfo
    /// scan and leave the rest of the query, token included, in clear.
    #[test]
    fn query_holding_an_at_sign_never_leaks_the_token() {
        for (input, want) in [
            ("https://h/p?e=a@b&token=RKCANARY-7f3a", "https://REDACTED"),
            ("https://u:x?y@h/p", "https://REDACTED"),
            ("h.example/p?e=a@b&token=RKCANARY-7f3a", "REDACTED"),
            (
                "reg.example/v2?token=RKCANARY-7f3a",
                "reg.example/v2?REDACTED",
            ),
        ] {
            let got = redact_value(input);
            assert_eq!(got, want, "{input}");
            assert!(!got.contains(C), "{input}: {got}");
            assert_eq!(redact_value(&got), got, "idempotent: {input}");
        }
        // The stderr backstop catches both shapes inside any message,
        // schemeless ones included.
        for url in [
            "https://h/p?e=a@b&token=RKCANARY-7f3a",
            "h.example/p?e=a@b&token=RKCANARY-7f3a",
            "reg.example/v2?token=RKCANARY-7f3a",
        ] {
            for m in [
                format!("bad value {url} here"),
                format!("bad value {url:?}"),
                serde_json::json!({ "message": url }).to_string(),
            ] {
                let r = redact_text(&m);
                assert!(!r.contains(C), "{m} -> {r}");
            }
        }
    }

    #[test]
    fn redact_text_leaves_ordinary_messages_alone() {
        for m in [
            "error: start server: address already in use (os error 98)",
            "unit rustkube@node.service failed; mail ops@example.com",
            "--initial-cluster entry \"1=127.0.0.1:7001\" is bad",
            "see https://kubernetes.io/docs/x for details",
            "unknown flag --foo? did you mean --foo-bar?",
            "is x=1? no",
        ] {
            assert!(matches!(redact_text(m), Cow::Borrowed(_)), "{m}");
        }
    }

    #[test]
    fn scrub_replaces_a_value_another_crate_formatted() {
        let v = "RKCANARY-7f3a@issuer.example";
        let msg = format!("service-account-issuer {v:?} is bad");
        let got = scrub(&msg, v);
        assert!(!got.contains(C), "{got}");
        assert!(got.contains("REDACTED@issuer.example"), "{got}");
    }
}
