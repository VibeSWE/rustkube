//! The `fileKeyRef` env-file syntax: upstream `pkg/kubelet/util/env.ParseEnv`
//! (Kubernetes 1.38), a strict subset of POSIX shell assignments.

/// Finds `key` in `content`. `Ok(None)` means the key is absent, `Ok(Some)`
/// carries its value, which may be empty.
///
/// * `VAR='value'`: values are single-quoted, literal and may span lines.
/// * A comment after a value needs a separating space or tab.
/// * Blanks before `VAR` are ignored; blanks before `=` are an error.
/// * Blanks after `=`, followed by nothing or a comment, assign `""`.
/// * Blank lines and lines starting with `#` are ignored.
///
/// Lines after the one that defines `key` are not checked.
///
/// # Errors
/// The first malformed line. The text never quotes the file's content.
pub(super) fn parse_env(content: &str, key: &str) -> Result<Option<String>, String> {
    let invalid = |line: usize, what: &str| {
        Err(format!(
            "invalid environment variable format at line {line}: {what}"
        ))
    };
    // Like `bufio.ScanLines`: one trailing `\r` is part of the line ending.
    let mut lines = content
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .zip(1usize..);
    while let Some((line, number)) = lines.next() {
        let line = line.trim_start_matches(BLANK);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name_part, value)) = line.split_once('=') else {
            return invalid(number, "missing '='");
        };
        let name = name_part.trim_end_matches(BLANK);
        if name.is_empty() {
            return invalid(number, "empty variable name");
        }
        if name != name_part {
            return invalid(number, "whitespace before '=' is not allowed");
        }
        if value.starts_with(BLANK) {
            let rest = value.trim_start_matches(BLANK);
            if !rest.is_empty() && !rest.starts_with('#') {
                return invalid(number, "unexpected content after whitespace following '='");
            }
            if name == key {
                return Ok(Some(String::new()));
            }
            continue;
        }
        let Some(mut rest) = value.strip_prefix('\'') else {
            return invalid(number, "value must be enclosed in single quotes");
        };
        let mut parsed = String::new();
        let mut last = number;
        loop {
            if let Some((before, after)) = rest.split_once('\'') {
                parsed.push_str(before);
                let trailing = after.trim_start_matches(BLANK);
                // Without a separating blank, `#` belongs to the shell word.
                let comment = trailing.len() != after.len() && trailing.starts_with('#');
                if !trailing.is_empty() && !comment {
                    return invalid(last, "unexpected content after closing quote");
                }
                break;
            }
            parsed.push_str(rest);
            parsed.push('\n');
            let Some((next, next_number)) = lines.next() else {
                return Err(format!(
                    "invalid environment variable format starting at line {number}: \
                     unclosed single quote"
                ));
            };
            (rest, last) = (next, next_number);
        }
        if name == key {
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

const BLANK: [char; 2] = [' ', '\t'];

#[cfg(test)]
mod tests {
    use super::parse_env;

    /// Upstream `TestParseEnv`: values, empty values and absent keys.
    #[test]
    fn values() {
        for (name, content, key, want) in [
            (
                "ignore leading whitespace",
                "   KEY1='val1'\n\t\tKEY2='val2'\nKEY3='val3'\n",
                "KEY2",
                Some("val2"),
            ),
            (
                "ignore blank and comment lines",
                "# comment\n\nKEY1='foo'\n   # another comment\n\nKEY2='bar'\n",
                "KEY2",
                Some("bar"),
            ),
            (
                "only whitespace after '=' assigns empty value",
                "KEY1=   \nKEY2='val2'\n",
                "KEY1",
                Some(""),
            ),
            (
                "whitespace and comment after '=' assigns empty value",
                "KEY1= # comment\nKEY2='val2'\n",
                "KEY1",
                Some(""),
            ),
            (
                "whitespace after '=' on another key is skipped",
                "KEY1= # comment\nKEY2='val2'\n",
                "KEY2",
                Some("val2"),
            ),
            (
                "tab and comment after '=' assigns empty value",
                "KEY1=\t# comment\nKEY2='val2'\n",
                "KEY1",
                Some(""),
            ),
            (
                "key not found returns empty",
                "KEY1='foo'\nKEY2='bar'\n",
                "KEY3",
                None,
            ),
            (
                "value with embedded #",
                "KEY1='foo#notcomment'\n",
                "KEY1",
                Some("foo#notcomment"),
            ),
            (
                "value with leading and trailing whitespace",
                "KEY1='   foo bar   '\n",
                "KEY1",
                Some("   foo bar   "),
            ),
            (
                "empty value",
                "KEY1='foo'\nKEY2=''\nKEY3='bar'\n",
                "KEY2",
                Some(""),
            ),
            (
                "multiple = in value",
                "KEY1='foo=bar=baz'\n",
                "KEY1",
                Some("foo=bar=baz"),
            ),
            (
                "comment after key value pair",
                "KEY1='foo'\nKEY2='bar' # comment\n",
                "KEY2",
                Some("bar"),
            ),
            (
                "tab before comment after closing quote",
                "KEY1='foo'\t# comment\n",
                "KEY1",
                Some("foo"),
            ),
            (
                "comment after empty quoted value",
                "KEY1='' # comment\n",
                "KEY1",
                Some(""),
            ),
            (
                "comment after multi-line quoted value",
                "KEY1='foo\nbar' # comment\n",
                "KEY1",
                Some("foo\nbar"),
            ),
            (
                "value contains ${VAR}, should not expand",
                "KEY1='${VAR}'\n",
                "KEY1",
                Some("${VAR}"),
            ),
            (
                "carriage returns end lines",
                "KEY1='a\r\nb'\r\nKEY2='c'\r",
                "KEY2",
                Some("c"),
            ),
            (
                "a malformed line after the key is not reached",
                "KEY1='foo'\nINVALID\n",
                "KEY1",
                Some("foo"),
            ),
        ] {
            let got = parse_env(content, key);
            assert_eq!(got.as_ref().map(Option::as_deref), Ok(want), "{name}");
        }
    }

    /// Upstream `TestParseEnv`: malformed files.
    #[test]
    fn errors() {
        for (name, content, key, want) in [
            (
                "whitespace around = and not allowed",
                "KEY1 = 'val1'\nKEY2=   'val2'\nKEY3='val3'\n",
                "KEY2",
                "at line 1: whitespace before '=' is not allowed",
            ),
            (
                "value after whitespace following '=' on another key",
                "KEY1= 'val1'\nKEY2='val2'\n",
                "KEY2",
                "at line 1: unexpected content after whitespace following '='",
            ),
            (
                "'#' directly after '='",
                "KEY1=#x\nKEY2='val2'\n",
                "KEY1",
                "value must be enclosed in single quotes",
            ),
            (
                "key is empty",
                "='foo'\nKEY2='bar'\n",
                "KEY2",
                "at line 1: empty variable name",
            ),
            (
                "hash directly after closing quote",
                "KEY1='foo'#suffix\n",
                "KEY1",
                "at line 1: unexpected content after closing quote",
            ),
            (
                "hash directly after empty quoted value",
                "KEY1=''#\n",
                "KEY1",
                "at line 1: unexpected content after closing quote",
            ),
            (
                "hash directly after multi-line closing quote",
                "KEY1='foo\nbar'#suffix\n",
                "KEY1",
                "at line 2: unexpected content after closing quote",
            ),
            (
                "hash directly after closing quote on another key",
                "KEY1='foo'#suffix\nKEY2='bar'\n",
                "KEY2",
                "at line 1: unexpected content after closing quote",
            ),
            (
                "invalid line",
                "KEY1='foo'\nINVALID_LINE\nKEY2='bar'\n",
                "KEY2",
                "at line 2: missing '='",
            ),
            (
                "unquoted value",
                "KEY1='foo'\nKEY2=bar\n",
                "KEY2",
                "at line 2: value must be enclosed in single quotes",
            ),
            (
                "double quoted value",
                "KEY1='foo'\nKEY2=\"bar\"\n",
                "KEY2",
                "value must be enclosed in single quotes",
            ),
            (
                "value with multiple adjacent quoted strings",
                "KEY1='foo''bar'",
                "KEY1",
                "unexpected content after closing quote",
            ),
            (
                "unclosed single quote",
                "KEY1='foo'\nKEY2='bar\nbaz\n",
                "KEY2",
                "starting at line 2: unclosed single quote",
            ),
        ] {
            let e = parse_env(content, key).expect_err(name);
            assert!(e.contains(want), "{name}: {e}");
            assert!(!e.contains("foo") && !e.contains("bar"), "{name}: {e}");
        }
    }
}
