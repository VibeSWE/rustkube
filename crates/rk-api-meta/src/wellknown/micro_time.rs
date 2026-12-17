//! `metav1.MicroTime` (`micro_time.go`, `micro_time_proto.go`): RFC 3339 with
//! exactly six fractional digits in JSON, microsecond-truncated `Timestamp`
//! in protobuf.

use std::fmt;

use super::error::{Error, ErrorKind, err};
use super::json;
use super::pb;
use super::time::{
    Frac, GO_ZERO_TIME_SECS, Time, format_rfc3339, normalise, parse_rfc3339, read_timestamp,
};

/// `metav1.MicroTime`: an instant with nanosecond storage whose wire forms
/// carry microseconds (sub-microsecond digits are truncated on encode, and on
/// protobuf decode, exactly like upstream).
///
/// The default value is Go's zero time (JSON `null`, empty protobuf message).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MicroTime {
    secs: i64,
    nanos: i32,
}

const _: () = assert!(core::mem::size_of::<MicroTime>() <= 16);

impl Default for MicroTime {
    fn default() -> Self {
        Self::ZERO
    }
}

impl MicroTime {
    /// Go's zero `time.Time` (`0001-01-01T00:00:00Z`).
    pub const ZERO: MicroTime = MicroTime {
        secs: GO_ZERO_TIME_SECS,
        nanos: 0,
    };

    /// `time.Unix(secs, nanos)` (nanos outside `[0, 1e9)` carry into seconds).
    #[must_use]
    pub fn from_unix(secs: i64, nanos: i64) -> Self {
        let (secs, nanos) = normalise(secs, nanos);
        Self { secs, nanos }
    }

    /// `time.Time.Unix()`: seconds since the Unix epoch (floor).
    #[must_use]
    pub const fn unix_seconds(&self) -> i64 {
        self.secs
    }

    /// `time.Time.Nanosecond()`, in `[0, 1e9)` (not truncated).
    #[must_use]
    pub const fn nanos(&self) -> i32 {
        self.nanos
    }

    /// Microseconds within the second (`Nanosecond() / 1000`, what the wire carries).
    #[must_use]
    pub const fn micros(&self) -> u32 {
        (self.nanos / 1000).unsigned_abs()
    }

    /// The same instant truncated to microseconds (what a wire round trip yields).
    #[must_use]
    pub const fn truncate_to_micros(&self) -> Self {
        Self {
            secs: self.secs,
            nanos: self.nanos / 1000 * 1000,
        }
    }

    /// `time.Time.IsZero()`.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.secs == GO_ZERO_TIME_SECS && self.nanos == 0
    }

    /// `time.Parse(RFC3339Micro, s)` with `RFC3339Micro =
    /// "2006-01-02T15:04:05.000000Z07:00"`: the six-digit fraction is mandatory
    /// and may use `.` or `,`.
    pub fn parse(s: &str) -> Result<Self, Error> {
        Self::parse_bytes(s.as_bytes())
    }

    fn parse_bytes(s: &[u8]) -> Result<Self, Error> {
        parse_rfc3339(s, Frac::Micro)
            .map(|(secs, nanos)| Self { secs, nanos })
            .ok_or_else(|| bad_micro_time(s))
    }

    /// Appends `t.UTC().Format(RFC3339Micro)` (no quotes; zero is formatted too).
    pub fn write_rfc3339_micro(&self, out: &mut Vec<u8>) {
        format_rfc3339(self.secs, Some(self.micros()), out);
    }

    /// `MicroTime.MarshalJSON`: `null` when zero, else the quoted
    /// `RFC3339Micro` string (always six fractional digits).
    pub fn write_json(&self, out: &mut Vec<u8>) {
        if self.is_zero() {
            out.extend_from_slice(b"null");
        } else {
            out.push(b'"');
            self.write_rfc3339_micro(out);
            out.push(b'"');
        }
    }

    /// `MicroTime.UnmarshalJSON(raw)`: `null` is the zero time; otherwise a
    /// JSON string parsed by `time.Parse(RFC3339Micro, s)`.
    pub fn read_json(&mut self, raw: &[u8]) -> Result<(), Error> {
        if raw == b"null" {
            *self = Self::ZERO;
            return Ok(());
        }
        *self = Self::parse_bytes(&json::str_token(raw)?)?;
        Ok(())
    }

    /// Size of the protobuf body (empty when zero).
    #[must_use]
    pub fn proto_len(&self) -> usize {
        if self.is_zero() {
            0
        } else {
            2 + pb::varint_i64_len(self.secs)
                + pb::varint_i64_len(i64::from(self.truncate_to_micros().nanos))
        }
    }

    /// `MicroTime.Marshal`: empty when zero, else `ProtoMicroTime()` =
    /// `{seconds, nanos: Nanosecond() truncated to µs}` (both always written).
    pub fn write_proto(&self, out: &mut Vec<u8>) {
        if !self.is_zero() {
            out.push(0x08);
            pb::put_varint_i64(out, self.secs);
            out.push(0x10);
            pb::put_varint_i64(out, i64::from(self.truncate_to_micros().nanos));
        }
    }

    /// `MicroTime.Unmarshal`: an empty body is the zero time; otherwise
    /// `time.Unix(seconds, Duration(nanos).Truncate(µs))`.
    pub fn read_proto(&mut self, body: &[u8]) -> Result<(), Error> {
        if body.is_empty() {
            *self = Self::ZERO;
            return Ok(());
        }
        let (secs, nanos) = read_timestamp(body)?;
        let nanos = i64::from(nanos);
        *self = Self::from_unix(secs, nanos - nanos % 1000);
        Ok(())
    }
}

#[cold]
#[inline(never)]
fn bad_micro_time(s: &[u8]) -> Error {
    err(
        ErrorKind::MicroTime,
        format!(
            "parsing time {:?} as \"2006-01-02T15:04:05.000000Z07:00\": cannot parse",
            String::from_utf8_lossy(s)
        ),
    )
}

impl fmt::Debug for MicroTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MicroTime({self})")
    }
}

impl fmt::Display for MicroTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut b = Vec::with_capacity(32);
        self.write_rfc3339_micro(&mut b);
        f.write_str(&String::from_utf8_lossy(&b))
    }
}

impl From<Time> for MicroTime {
    fn from(t: Time) -> Self {
        Self {
            secs: t.unix_seconds(),
            nanos: t.nanos(),
        }
    }
}

impl From<MicroTime> for Time {
    fn from(t: MicroTime) -> Self {
        Time::from_unix(t.secs, i64::from(t.nanos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn js(t: MicroTime) -> String {
        let mut v = Vec::new();
        t.write_json(&mut v);
        String::from_utf8(v).unwrap()
    }

    #[test]
    fn json_six_digits_and_truncation() {
        let jan1 = 1_704_067_200;
        assert_eq!(
            js(MicroTime::from_unix(jan1, 0)),
            r#""2024-01-01T00:00:00.000000Z""#
        );
        assert_eq!(
            js(MicroTime::from_unix(jan1, 123_456_789)),
            r#""2024-01-01T00:00:00.123456Z""#
        );
        assert_eq!(js(MicroTime::ZERO), "null");
        assert_eq!(
            js(MicroTime::from_unix(-1, 999_999_999)),
            r#""1969-12-31T23:59:59.999999Z""#
        );
    }

    #[test]
    fn parse_requires_exact_micro_field() {
        let jan1 = 1_704_067_200;
        let p = |s: &str| MicroTime::parse(s).ok();
        assert_eq!(
            p("2024-01-01T00:00:00.123456Z"),
            Some(MicroTime::from_unix(jan1, 123_456_000))
        );
        assert_eq!(
            p("2024-01-01T00:00:00,123456Z"),
            Some(MicroTime::from_unix(jan1, 123_456_000))
        );
        assert_eq!(
            p("2024-01-01T02:00:00.000001+02:00"),
            Some(MicroTime::from_unix(jan1, 1000))
        );
        // Go's `atoi` on the field: a leading `+`, or `-` with all zeros.
        assert_eq!(
            p("2024-01-01T00:00:00.+12345Z"),
            Some(MicroTime::from_unix(jan1, 12_345_000))
        );
        assert_eq!(
            p("2024-01-01T00:00:00.-00000Z"),
            Some(MicroTime::from_unix(jan1, 0))
        );
        for bad in [
            "2024-01-01T00:00:00Z",
            "2024-01-01T00:00:00.12345Z",
            "2024-01-01T00:00:00.1234567Z",
            "2024-01-01T00:00:00.-12345Z",
            "2024-01-01T00:00:00.12345aZ",
        ] {
            assert_eq!(p(bad), None, "{bad}");
        }
    }

    #[test]
    fn proto_truncates_to_micros() {
        let t = MicroTime::from_unix(1_704_067_200, 123_456_789);
        let mut b = Vec::new();
        t.write_proto(&mut b);
        assert_eq!(b.len(), t.proto_len());
        let mut back = MicroTime::ZERO;
        back.read_proto(&b).unwrap();
        assert_eq!(back, t.truncate_to_micros());
        assert_eq!(back.nanos(), 123_456_000);
        // Crafted nanos are truncated then normalised like `time.Unix`.
        let mut c = Vec::new();
        c.extend_from_slice(&[0x08, 0x0a, 0x10]);
        pb::put_varint(&mut c, (-1_500i64).cast_unsigned());
        back.read_proto(&c).unwrap();
        assert_eq!((back.unix_seconds(), back.nanos()), (9, 999_999_000));
        back.read_proto(&[]).unwrap();
        assert!(back.is_zero());
        let mut z = Vec::new();
        MicroTime::ZERO.write_proto(&mut z);
        assert!(z.is_empty());
    }

    /// `seconds` varint whose terminal 10th byte overflows 64 bits (`> 1`)
    /// is rejected rather than silently truncated.
    #[test]
    fn rejects_overflowing_tenth_varint_byte() {
        // field 1 (seconds), varint: nine 0xff continuation bytes + a 10th byte.
        let body = |last: u8| {
            let mut b = vec![0x08];
            b.extend_from_slice(&[0xff; 9]);
            b.push(last);
            b
        };
        let mut t = MicroTime::default();
        assert!(t.read_proto(&body(0x02)).is_err());
        assert!(t.read_proto(&body(0x7f)).is_err());
        // Bit 63 alone is fine: -1 seconds.
        let mut t = MicroTime::default();
        t.read_proto(&body(0x01)).unwrap();
        assert_eq!(t.unix_seconds(), -1);
    }
}
