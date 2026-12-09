//! The captured requests and kernel replies in `testdata/overlay_netlink.hex`.

const FIXTURES: &str = include_str!("../testdata/overlay_netlink.hex");

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Every datagram recorded under `name`, in order.
pub(crate) fn datagrams(name: &str) -> Vec<Vec<u8>> {
    let found: Vec<Vec<u8>> = FIXTURES
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut parts = l.split_whitespace();
            (parts.next() == Some(name)).then(|| unhex(parts.nth(1).expect("hex column")))
        })
        .collect();
    assert!(!found.is_empty(), "no fixture {name}");
    found
}

/// The single datagram recorded under `name`.
pub(crate) fn one(name: &str) -> Vec<u8> {
    let mut all = datagrams(name);
    assert_eq!(all.len(), 1, "{name}");
    all.remove(0)
}

/// `nlmsg_seq` of a captured request.
pub(crate) fn seq_of(msg: &[u8]) -> u32 {
    u32::from_ne_bytes(msg[8..12].try_into().expect("seq"))
}

/// `nlmsg_seq` of the first message of a captured reply.
pub(crate) fn reply_seq(name: &str) -> u32 {
    seq_of(&datagrams(name)[0])
}

/// Lowercase hex of `b`, for readable golden diffs.
pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            write!(s, "{x:02x}").expect("writing to a String cannot fail");
            s
        })
}

/// Asserts `ours` is byte-for-byte the request `iproute2` sent for `name`.
pub(crate) fn assert_golden(name: &str, ours: &[u8]) {
    assert_eq!(hex(ours), hex(&one(name)), "{name} differs from iproute2");
}
