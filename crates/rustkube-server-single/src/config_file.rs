//! `server --config FILE`: flags from a YAML file (k3s-style).
//!
//! Every key is a `server` flag name without the leading `--`; values are
//! scalars, booleans or lists (a list repeats the flag):
//!
//! ```yaml
//! # /etc/rustkube/config.yaml
//! node-name: mini-1
//! pod-cidr: 10.42.0.0/16
//! disable: [proxy, metrics]
//! insecure-registry:
//!   - 10.0.0.5:5000
//! spawn-runtime: false
//! ```
//!
//! The file is found from `--config FILE`, else `RUSTKUBE_CONFIG`, else
//! [`DEFAULT_CONFIG_PATH`] when it exists. Its flags are applied **before**
//! the command line, so a flag given on the command line wins (list flags
//! such as `insecure-registry` combine). Only that flat subset of YAML is
//! accepted (no nesting, anchors, multi-line strings or documents): anything
//! else is rejected with its line number rather than guessed at.

use std::path::{Path, PathBuf};

use crate::cli::{is_known_flag, suggest_flag};
use crate::error::{ErrorCode, ServerError, err_config};

/// Config file read when neither `--config` nor `RUSTKUBE_CONFIG` is given (if it exists).
pub const DEFAULT_CONFIG_PATH: &str = "/etc/rustkube/config.yaml";

/// Largest accepted config file.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// One `key: value` (list items are separate entries), with its line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    /// Flag name without `--`.
    pub key: String,
    /// Scalar value as text (`true` / `false` for booleans).
    pub value: String,
    /// 1-based line number.
    pub line: usize,
}

#[cold]
#[inline(never)]
fn err_at(origin: &Path, line: usize, msg: &str) -> ServerError {
    err_config(format!("{}:{line}: {msg}", origin.display()))
}

/// Parses the flat YAML subset described in the module docs.
///
/// # Errors
/// [`ServerError`] naming `origin` and the line for anything outside it.
pub fn parse(text: &str, origin: &Path) -> Result<Vec<Entry>, ServerError> {
    let mut out = Vec::new();
    // Key awaiting `- item` lines (its value was empty).
    let mut open_list: Option<(String, usize, bool)> = None;
    for (idx, raw) in text.lines().enumerate() {
        let line = idx + 1;
        let body = strip_comment(raw).trim_end();
        if body.trim().is_empty() || (line == 1 && body.trim() == "---") {
            continue;
        }
        let indented = body.starts_with([' ', '\t']);
        let trimmed = body.trim_start();
        if let Some(item) = trimmed
            .strip_prefix("- ")
            .or((trimmed == "-").then_some(""))
        {
            let Some((key, _, items)) = open_list.as_mut() else {
                return Err(err_at(origin, line, "list item without a `key:` above it"));
            };
            out.push(Entry {
                key: key.clone(),
                value: scalar(item.trim(), origin, line)?,
                line,
            });
            *items = true;
            continue;
        }
        if indented {
            return Err(err_at(
                origin,
                line,
                "nested settings are not supported: every key is a top-level `server` flag name",
            ));
        }
        if let Some((key, kline, false)) = open_list.take() {
            return Err(err_at(origin, kline, &format!("`{key}:` has no value")));
        }
        let Some((key, value)) = trimmed.split_once(':') else {
            return Err(err_at(origin, line, "expected `flag-name: value`"));
        };
        let key = key.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(err_at(origin, line, &format!("invalid key {key:?}")));
        }
        let value = value.trim();
        if value.is_empty() {
            open_list = Some((key.to_owned(), line, false));
        } else if let Some(inner) = value.strip_prefix('[') {
            let inner = inner
                .strip_suffix(']')
                .ok_or_else(|| err_at(origin, line, "unterminated `[` list"))?;
            for item in inner.split(',').map(str::trim).filter(|v| !v.is_empty()) {
                out.push(Entry {
                    key: key.to_owned(),
                    value: scalar(item, origin, line)?,
                    line,
                });
            }
        } else if value.starts_with(['{', '&', '*', '|', '>', '!']) {
            return Err(err_at(
                origin,
                line,
                "maps, anchors, tags and block strings are not supported; write a plain value",
            ));
        } else {
            out.push(Entry {
                key: key.to_owned(),
                value: scalar(value, origin, line)?,
                line,
            });
        }
    }
    if let Some((key, kline, false)) = open_list {
        return Err(err_at(origin, kline, &format!("`{key}:` has no value")));
    }
    Ok(out)
}

/// `raw` without a trailing ` # comment` (a `#` inside quotes is kept).
fn strip_comment(raw: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut prev_space = true;
    for (i, c) in raw.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '\'' | '"') => quote = Some(c),
            (None, '#') if prev_space => return raw.get(..i).unwrap_or(raw),
            _ => {}
        }
        prev_space = c.is_whitespace();
    }
    raw
}

/// A plain, `'single'` or `"double"` (with `\"`, `\\`, `\n`, `\t`) scalar.
fn scalar(v: &str, origin: &Path, line: usize) -> Result<String, ServerError> {
    if let Some(inner) = v.strip_prefix('\'') {
        return inner
            .strip_suffix('\'')
            .map(|s| s.replace("''", "'"))
            .ok_or_else(|| err_at(origin, line, "unterminated ' quote"));
    }
    if let Some(inner) = v.strip_prefix('"') {
        let inner = inner
            .strip_suffix('"')
            .ok_or_else(|| err_at(origin, line, "unterminated \" quote"))?;
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(e @ ('"' | '\\')) => out.push(e),
                _ => return Err(err_at(origin, line, "unsupported escape in \"…\"")),
            }
        }
        return Ok(out);
    }
    Ok(match v {
        "yes" | "on" | "True" | "TRUE" => "true".to_owned(),
        "no" | "off" | "False" | "FALSE" => "false".to_owned(),
        other => other.to_owned(),
    })
}

/// `--config FILE` / `--config=FILE` removed from `items` (the server
/// argv after `server`), plus the path it named.
fn take_config_flag(items: &mut Vec<String>) -> Result<Option<PathBuf>, ServerError> {
    let mut found = None;
    let mut i = 0;
    while let Some(a) = items.get(i) {
        if let Some(v) = a.strip_prefix("--config=") {
            found = Some(PathBuf::from(v));
            items.remove(i);
        } else if a == "--config" {
            let v = items.get(i + 1).cloned().ok_or_else(|| {
                err_config("missing value for --config (write `--config FILE`)")
                    .with_code(ErrorCode::MissingFlagValue)
            })?;
            found = Some(PathBuf::from(v));
            items.drain(i..i + 2);
        } else {
            i += 1;
        }
    }
    Ok(found)
}

/// The server argv (`items`, after `server`) with the config file's flags
/// inserted first; `env_config` is `RUSTKUBE_CONFIG`, `default_path` the
/// implicit [`DEFAULT_CONFIG_PATH`].
///
/// # Errors
/// [`ServerError`] when an explicitly named file is unreadable, or any
/// config file is malformed or names an unknown flag.
pub fn with_config_args(
    mut items: Vec<String>,
    env_config: Option<&str>,
    default_path: &Path,
) -> Result<Vec<String>, ServerError> {
    let explicit = take_config_flag(&mut items)?
        .or_else(|| env_config.filter(|v| !v.is_empty()).map(PathBuf::from));
    let path = match explicit {
        Some(p) => p,
        None if default_path.is_file() => default_path.to_path_buf(),
        None => return Ok(items),
    };
    let text = read_limited(&path)?;
    config_flags(items, &path, &text)
}

/// [`with_config_args`] with the configuration's bytes given (`config`:
/// its path, for messages, and the text the caller read through its own
/// checked handle; `None`: no configuration file), never read by name
/// here. A `--config` flag in `items` is dropped: the caller resolved it.
///
/// # Errors
/// [`ServerError`] when the text is larger than the cap, malformed or
/// names an unknown flag.
pub fn with_config_text(
    mut items: Vec<String>,
    config: Option<(&Path, &str)>,
) -> Result<Vec<String>, ServerError> {
    take_config_flag(&mut items)?;
    let Some((path, text)) = config else {
        return Ok(items);
    };
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
        return Err(err_config(format!(
            "config {} is larger than {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    config_flags(items, path, text)
}

/// The configuration `text` (from `path`) as `--flag=value` words, then
/// `items`.
fn config_flags(items: Vec<String>, path: &Path, text: &str) -> Result<Vec<String>, ServerError> {
    let mut args = Vec::new();
    for e in parse(text, path)? {
        let flag = format!("--{}", e.key);
        if e.key == "config" || !is_known_flag(&flag) {
            let hint = suggest_flag(&flag).map_or_else(String::new, |s| {
                format!("; did you mean {}?", s.strip_prefix("--").unwrap_or(s))
            });
            return Err(err_at(
                path,
                e.line,
                &format!(
                    "unknown setting {:?}{hint} (keys are `server` flag names)",
                    e.key
                ),
            )
            .with_code(ErrorCode::UnknownFlag));
        }
        args.push(format!("{flag}={}", e.value));
    }
    args.extend(items);
    Ok(args)
}

fn read_limited(path: &Path) -> Result<String, ServerError> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)
        .map_err(|e| err_config(format!("read config {}: {e}", path.display())))?;
    let mut text = String::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| err_config(format!("read config {}: {e}", path.display())))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
        return Err(err_config(format!(
            "config {} is larger than {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-324 R8-3: the caller's checked bytes are parsed; a `--config`
    /// word is dropped and nothing is read by name.
    #[test]
    fn config_text_is_parsed_without_reading_by_name() {
        let got = with_config_text(
            vec![
                "--config".to_owned(),
                "/nonexistent/config.yaml".to_owned(),
                "--data-dir=/x".to_owned(),
            ],
            Some((Path::new("/etc/c.yaml"), "disable-agent: true\n")),
        )
        .unwrap();
        assert_eq!(got, ["--disable-agent=true", "--data-dir=/x"]);
        assert!(with_config_text(Vec::new(), Some((Path::new("/c"), "bogus-key: 1\n"))).is_err());
        assert_eq!(
            with_config_text(vec!["--data-dir=/x".to_owned()], None).unwrap(),
            ["--data-dir=/x"]
        );
    }

    fn p() -> &'static Path {
        Path::new("c.yaml")
    }

    fn kv(entries: &[Entry]) -> Vec<(&str, &str)> {
        entries
            .iter()
            .map(|e| (e.key.as_str(), e.value.as_str()))
            .collect()
    }

    #[test]
    fn parses_flat_k3s_style_config() {
        let text = "---\n# comment\nnode-name: mini-1   # trailing\npod-cidr: \"10.42.0.0/16\"\n\
                    disable: [proxy, 'metrics']\ninsecure-registry:\n  - 10.0.0.5:5000\n  - \"r:5000\"\n\
                    spawn-runtime: no\nresolv-conf: '/etc/my#resolv'\n";
        let got = parse(text, p()).unwrap();
        assert_eq!(
            kv(&got),
            [
                ("node-name", "mini-1"),
                ("pod-cidr", "10.42.0.0/16"),
                ("disable", "proxy"),
                ("disable", "metrics"),
                ("insecure-registry", "10.0.0.5:5000"),
                ("insecure-registry", "r:5000"),
                ("spawn-runtime", "false"),
                ("resolv-conf", "/etc/my#resolv"),
            ]
        );
        assert_eq!(got.get(1).map(|e| e.line), Some(4));
    }

    #[test]
    fn rejects_what_it_does_not_understand_with_line_numbers() {
        for (text, needle) in [
            ("kubelet:\n  max-pods: 5\n", "c.yaml:2: nested settings"),
            ("node-name: {a: b}\n", "c.yaml:1: maps, anchors"),
            ("- x\n", "c.yaml:1: list item without"),
            ("node-name:\n", "c.yaml:1: `node-name:` has no value"),
            ("just text\n", "c.yaml:1: expected"),
            ("x: \"unterminated\n", "unterminated"),
        ] {
            let err = parse(text, p()).unwrap_err();
            assert!(
                err.message().contains(needle),
                "{text:?}: {}",
                err.message()
            );
        }
    }

    #[test]
    fn config_flags_come_first_so_the_command_line_wins() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("rk.yaml");
        std::fs::write(&f, "node-name: from-file\ndisable: [proxy]\n").unwrap();
        let items = vec![
            "--config".to_owned(),
            f.display().to_string(),
            "--node-name=cli".to_owned(),
        ];
        let args = with_config_args(items, None, Path::new("/nonexistent")).unwrap();
        assert_eq!(
            args,
            [
                "--node-name=from-file",
                "--disable=proxy",
                "--node-name=cli"
            ]
        );
        // RUSTKUBE_CONFIG works too; the default path is used only when present.
        let args = with_config_args(Vec::new(), f.to_str(), Path::new("/nonexistent")).unwrap();
        assert_eq!(args.len(), 2);
        assert!(
            with_config_args(Vec::new(), None, Path::new("/nonexistent"))
                .unwrap()
                .is_empty()
        );
        let args = with_config_args(Vec::new(), None, &f).unwrap();
        assert_eq!(args.len(), 2);
    }

    #[test]
    fn unknown_keys_get_a_suggestion_and_missing_explicit_file_errors() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("rk.yaml");
        std::fs::write(&f, "node-nme: x\n").unwrap();
        let err = with_config_args(vec!["--config".into(), f.display().to_string()], None, p())
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::UnknownFlag);
        assert!(
            err.message().contains("did you mean node-name?"),
            "{}",
            err.message()
        );
        let err =
            with_config_args(vec!["--config=/nonexistent/rk.yaml".into()], None, p()).unwrap_err();
        assert!(
            err.message().contains("read config /nonexistent/rk.yaml"),
            "{}",
            err.message()
        );
    }
}
