//! JSON kind sniffing for the examples. An apiserver knows the kind from the request path;
//! these probes only have a file, so they look for a top-level-looking `"kind": "PodList"`
//! member, tolerating JSON whitespace around the `:` (the same rule as the fixture test
//! dispatcher in `tests/upstream_fixtures.rs`).

/// Whether a JSON document declares `"kind":"PodList"` (whitespace-insensitive).
pub fn json_is_pod_list(data: &[u8]) -> bool {
    let ws = |mut i: usize| {
        while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        i
    };
    const NEEDLE: &[u8] = b"\"kind\"";
    let mut from = 0;
    while let Some(off) = data[from..].windows(NEEDLE.len()).position(|w| w == NEEDLE) {
        let i = ws(from + off + NEEDLE.len());
        if data.get(i) == Some(&b':') && data[ws(i + 1)..].starts_with(b"\"PodList\"") {
            return true;
        }
        from += off + 1;
    }
    false
}
