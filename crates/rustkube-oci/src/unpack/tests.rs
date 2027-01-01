use super::*;

/// Larger layers are the caller's explicit choice, and the image total
/// does not grow with them.
#[test]
fn default_size_limits() {
    assert_eq!(UnpackOptions::default().max_unpacked_bytes, 4 << 30);
    assert_eq!(DEFAULT_MAX_IMAGE_UNPACKED_BYTES, 16 << 30);
}

#[test]
fn base256_overflow_and_negative_rejection() {
    // 2^80 overflows u64!
    let overflow_field = [0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(parse_tar_u64(&overflow_field).is_err());

    // Sign-extension negative value in unsigned field must be rejected!
    let neg_field = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    ];
    assert!(parse_tar_u64(&neg_field).is_err());
    // Signed mtime accepts -2 cleanly:
    assert_eq!(parse_tar_i64(&neg_field).unwrap(), -2);
    // Signed overflow (`-64 * 2^88`) must be rejected:
    let neg_overflow = [0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(parse_tar_i64(&neg_overflow).is_err());

    // Valid 64-bit base-256 value (`1 << 56`):
    let valid_field = [0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(parse_tar_u64(&valid_field).unwrap(), 1u64 << 56);
}

#[test]
fn negative_fractional_pax_timestamps() {
    assert_eq!(parse_pax_timestamp("-0.5"), Some((-1, 500_000_000)));
    assert_eq!(parse_pax_timestamp("-1.25"), Some((-2, 750_000_000)));
    assert_eq!(parse_pax_timestamp("-1.0"), Some((-1, 0)));
    assert_eq!(parse_pax_timestamp("-0.0"), Some((0, 0)));
    assert_eq!(
        parse_pax_timestamp("1700000000.5"),
        Some((1_700_000_000, 500_000_000))
    );
}
