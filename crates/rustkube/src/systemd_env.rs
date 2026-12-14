//! What a RustKube unit sees from its `EnvironmentFile=` (the
//! [`crate::service::ENV_FILE`]), decoded the way systemd decodes it, for
//! callers outside the unit (`rustkube uninstall` resolving the server's
//! `RUSTKUBE_CONFIG` and the agent's `RUSTKUBE_AGENT_ARGS`).
//!
//! * [`parse_environment_file`]: systemd's env-file grammar
//!   (`load_env_file`): `KEY=VALUE` lines, `#` / `;` comment lines, single
//!   quotes (literal), double quotes (backslash escapes `"` `\` `` ` `` `$`
//!   and newline), backslash escapes and line continuations outside quotes,
//!   unquoted trailing whitespace dropped, assignments with an invalid
//!   name ignored; the last assignment of a name wins ([`lookup`]).
//! * [`split_exec_words`]: how an unbraced `$VAR` word on `ExecStart=`
//!   expands: the value split at whitespace into words, quotes removed
//!   (`'...'` literal, `"..."` with backslash escapes, a backslash outside
//!   quotes escaping the next character; an unterminated quote ends at the
//!   end of the value).

/// Every valid `(name, value)` assignment of `text`, in file order.
#[must_use]
pub fn parse_environment_file(text: &str) -> Vec<(String, String)> {
    let mut p = EnvParser::default();
    let mut state = S::PreKey;
    for c in text.chars() {
        state = p.step(state, c);
    }
    if matches!(
        state,
        S::PreValue | S::Value | S::ValueEscape | S::Single | S::Double | S::DoubleEscape
    ) {
        p.push();
    }
    p.out
}

/// [`parse_environment_file`]'s states (systemd's env-file parser).
#[derive(Clone, Copy, PartialEq, Eq)]
enum S {
    PreKey,
    Key,
    PreValue,
    Value,
    ValueEscape,
    Single,
    Double,
    DoubleEscape,
    Comment,
    CommentEscape,
}

#[derive(Default)]
struct EnvParser {
    out: Vec<(String, String)>,
    key: String,
    value: String,
    /// Length of `value` before its unquoted trailing whitespace.
    trim_to: Option<usize>,
}

const fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

const fn is_nl(c: char) -> bool {
    matches!(c, '\n' | '\r')
}

impl EnvParser {
    fn push(&mut self) {
        if let Some(n) = self.trim_to.take() {
            self.value.truncate(n);
        }
        let k = self.key.trim_end().to_owned();
        let v = core::mem::take(&mut self.value);
        if valid_name(&k) {
            self.out.push((k, v));
        }
        self.key.clear();
    }

    fn step(&mut self, state: S, c: char) -> S {
        match state {
            S::PreKey if c == '#' || c == ';' => S::Comment,
            S::PreKey if is_ws(c) => S::PreKey,
            S::Key if is_nl(c) => {
                self.key.clear();
                S::PreKey
            }
            S::Key if c == '=' => {
                self.trim_to = None;
                S::PreValue
            }
            S::PreKey | S::Key => {
                self.key.push(c);
                S::Key
            }
            S::PreValue | S::Value if is_nl(c) => {
                self.push();
                S::PreKey
            }
            S::PreValue if c == '\'' => S::Single,
            S::PreValue if c == '"' => S::Double,
            S::PreValue if is_ws(c) => S::PreValue,
            S::PreValue | S::Value if c == '\\' => {
                self.trim_to = None;
                S::ValueEscape
            }
            S::PreValue | S::Value => {
                if !is_ws(c) {
                    self.trim_to = None;
                } else if self.trim_to.is_none() {
                    self.trim_to = Some(self.value.len());
                }
                self.value.push(c);
                S::Value
            }
            S::ValueEscape => {
                // An escaped newline is a line continuation.
                if !is_nl(c) {
                    self.value.push(c);
                }
                S::Value
            }
            S::Single if c == '\'' => S::PreValue,
            S::Double if c == '"' => S::PreValue,
            S::Double if c == '\\' => S::DoubleEscape,
            S::Single | S::Double => {
                self.value.push(c);
                state
            }
            S::DoubleEscape => {
                if matches!(c, '"' | '\\' | '`' | '$') {
                    self.value.push(c);
                } else if c != '\n' {
                    self.value.push('\\');
                    self.value.push(c);
                }
                S::Double
            }
            S::Comment if c == '\\' => S::CommentEscape,
            S::Comment if is_nl(c) => S::PreKey,
            S::Comment | S::CommentEscape => S::Comment,
        }
    }
}

/// A valid environment variable name for systemd (`[A-Za-z_][A-Za-z0-9_]*`).
fn valid_name(k: &str) -> bool {
    let mut chars = k.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The value of the last assignment of `name` in env file `text`.
#[must_use]
pub fn lookup(text: &str, name: &str) -> Option<String> {
    parse_environment_file(text)
        .into_iter()
        .rev()
        .find_map(|(k, v)| (k == name).then_some(v))
}

/// The arguments an unbraced `$VAR` word on `ExecStart=` expands to when
/// `VAR` is `value`.
#[must_use]
pub fn split_exec_words(value: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut chars = value.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        if chars.peek().is_none() {
            return words;
        }
        let mut w = String::new();
        while let Some(c) = chars.next() {
            match c {
                c if c.is_whitespace() => break,
                '\\' => w.push(chars.next().unwrap_or('\\')),
                '\'' => {
                    for q in chars.by_ref() {
                        if q == '\'' {
                            break;
                        }
                        w.push(q);
                    }
                }
                '"' => {
                    while let Some(q) = chars.next() {
                        match q {
                            '"' => break,
                            '\\' => w.push(chars.next().unwrap_or('\\')),
                            q => w.push(q),
                        }
                    }
                }
                c => w.push(c),
            }
        }
        words.push(w);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn env_file_grammar_matches_systemd() {
        let text = "\
# comment with a = sign
; another comment \\
   continued comment = still a comment
HTTPS_PROXY=http://proxy:3128
  SPACED = value with  inner  spaces  \t
SINGLE='it''s literal \\n $HOME'
DOUBLE=\"a \\\"quoted\\\" \\$path \\x\"
CONT=first \\
second
QCONT=\"one \\
two\"
EMPTY=
not a valid name=1
1BAD=1
NOEQUALS
LAST=one
LAST=two
";
        assert_eq!(
            parse_environment_file(text),
            kv(&[
                ("HTTPS_PROXY", "http://proxy:3128"),
                ("SPACED", "value with  inner  spaces"),
                ("SINGLE", "its literal \\n $HOME"),
                ("DOUBLE", "a \"quoted\" $path \\x"),
                ("CONT", "first second"),
                ("QCONT", "one two"),
                ("EMPTY", ""),
                ("LAST", "one"),
                ("LAST", "two"),
            ])
        );
        assert_eq!(lookup(text, "LAST").as_deref(), Some("two"));
        assert_eq!(lookup(text, "MISSING"), None);
        // A line starting with `=` has an invalid (empty-prefixed) name.
        assert_eq!(lookup("=A=1\n", "A"), None);
        // The last line needs no newline.
        assert_eq!(lookup("A=1\nB='x y'", "B").as_deref(), Some("x y"));
    }

    #[test]
    fn exec_words_split_like_an_unbraced_var_on_exec_start() {
        let w = |s: &str| split_exec_words(s);
        assert_eq!(w(""), Vec::<String>::new());
        assert_eq!(w("  --a  b\t--c=d "), ["--a", "b", "--c=d"]);
        assert_eq!(
            w("--cni-bin-dir '/opt/rk cni'"),
            ["--cni-bin-dir", "/opt/rk cni"]
        );
        assert_eq!(w("--x=\"/a b\"/c"), ["--x=/a b/c"]);
        assert_eq!(w(r#""a \" b" c\ d"#), ["a \" b", "c d"]);
        assert_eq!(w("'' x"), ["", "x"]);
        // An unterminated quote runs to the end.
        assert_eq!(w("--d '/x y"), ["--d", "/x y"]);
    }

    #[test]
    fn env_file_value_then_exec_words_compose() {
        // The value is decoded first (outer quotes), then split (inner).
        let text =
            "RUSTKUBE_AGENT_ARGS=\"--cni-bin-dir '/opt/rk cni' --data-dir \\\"/srv/a b\\\"\"\n";
        let v = lookup(text, "RUSTKUBE_AGENT_ARGS").unwrap();
        assert_eq!(
            split_exec_words(&v),
            ["--cni-bin-dir", "/opt/rk cni", "--data-dir", "/srv/a b"]
        );
    }
}
