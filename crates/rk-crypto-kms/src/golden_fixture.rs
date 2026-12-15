//! Test-only byte-exact golden fixtures (F-038): an on-disk or on-wire
//! encoding is pinned as the full hex of its bytes in `src/testdata/*.hex`,
//! so any byte change fails CI and prints the new bytes. A deliberate format
//! change needs a migration story, not just a re-pinned fixture. Each golden
//! has an always-on check test and a separate `#[ignore]`d regenerator
//! ([`regenerate`]), so CI only ever compares.

/// Decodes a hex fixture (ASCII hex digits; whitespace and `#` comment lines
/// ignored).
pub(crate) fn parse_hex(fixture: &str) -> Vec<u8> {
    let nibbles: Vec<u8> = fixture
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .map(|c| match c.to_digit(16).map(u8::try_from) {
            Some(Ok(d)) => d,
            _ => panic!("non-hex {c:?} in fixture"),
        })
        .collect();
    assert!(
        nibbles.len().is_multiple_of(2),
        "odd number of hex digits in fixture"
    );
    nibbles
        .chunks_exact(2)
        .map(|p| p.iter().fold(0u8, |acc, &n| (acc << 4) | n))
        .collect()
}

/// `bytes` as fixture text: lowercase hex, 32 bytes per line.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2 + bytes.len() / 32 + 1);
    for line in bytes.chunks(32) {
        for &b in line {
            for n in [b >> 4, b & 0x0f] {
                out.push(char::from(
                    DIGITS.get(usize::from(n)).copied().unwrap_or(b'?'),
                ));
            }
        }
        out.push('\n');
    }
    out
}

/// Writes `bytes` as the fixture at `path` (absolute; under
/// `CARGO_MANIFEST_DIR`) with a `#` header line. Only the `#[ignore]`d
/// regenerator tests call this: CI never rewrites a fixture.
pub(crate) fn regenerate(path: &str, header: &str, bytes: &[u8]) {
    let text = format!("# {header}\n{}", to_hex(bytes));
    std::fs::write(path, &text).unwrap_or_else(|e| panic!("write {path}: {e}"));
    println!("regenerated {path} ({} bytes):\n{text}", bytes.len());
}

/// Panics unless `actual` equals the pinned `fixture` byte for byte; the
/// message names the first differing offset and carries the new fixture text.
pub(crate) fn assert_golden(what: &str, fixture: &str, actual: &[u8]) {
    let want = parse_hex(fixture);
    if want == actual {
        return;
    }
    let first = want
        .iter()
        .zip(actual)
        .position(|(a, b)| a != b)
        .unwrap_or(want.len().min(actual.len()));
    panic!(
        "{what}: golden bytes changed (pinned {} bytes, now {}; first difference at byte {first}).\n\
         new fixture text:\n{}",
        want.len(),
        actual.len(),
        to_hex(actual)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrips_and_ignores_layout() {
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(parse_hex(&to_hex(&bytes)), bytes);
        assert_eq!(parse_hex("# comment\n0a FF\n\n10\n"), [0x0a, 0xff, 0x10]);
        assert_golden("same", "0aff", &[0x0a, 0xff]);
    }

    #[test]
    #[should_panic(expected = "first difference at byte 1")]
    fn one_flipped_byte_fails() {
        assert_golden("flip", "0aff10", &[0x0a, 0xfe, 0x10]);
    }
}
