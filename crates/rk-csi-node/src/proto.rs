//! Minimal proto3 wire codec for the CSI v1 and kubelet `pluginregistration`
//! messages.
//!
//! Only the wire shapes those two `.proto` files use are supported: varint
//! scalars (`bool`, `int32`/enums, `int64`), length-delimited `string`,
//! nested messages, `repeated` messages / strings and `map<string, string>`.
//! Unknown fields (any wire type except the deprecated groups) are skipped, so
//! newer CSI drivers that add fields stay wire-compatible. Single-arm `oneof`s
//! are plain `Option<Message>` fields; multi-arm `oneof`s are Rust enums with
//! hand-written [`Message`] impls (one arm on encode, last arm wins on decode).
//!
//! Messages are declared with [`proto_message!`](crate::proto_message), which
//! generates a plain `pub struct` plus a [`Message`] impl.

use std::collections::BTreeMap;
use std::fmt;

/// Maximum nesting depth accepted while decoding (defends against stack
/// exhaustion on hostile input; CSI messages nest at most 4 deep).
const MAX_DEPTH: u32 = 32;

/// Protobuf wire type of a field key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireType {
    /// `0`: base-128 varint.
    Varint,
    /// `1`: little-endian 64-bit.
    Fixed64,
    /// `2`: length-delimited bytes.
    Len,
    /// `5`: little-endian 32-bit.
    Fixed32,
}

/// A malformed protobuf payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError(&'static str);

impl DecodeError {
    pub(crate) const fn new(reason: &'static str) -> Self {
        Self(reason)
    }

    /// Static description of the defect.
    #[must_use]
    pub fn reason(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid protobuf: {}", self.0)
    }
}

impl std::error::Error for DecodeError {}

/// Appends `v` as a base-128 varint.
pub fn encode_varint(mut v: u64, buf: &mut Vec<u8>) {
    while v >= 0x80 {
        // Truncation to the low 7 bits is the varint encoding itself.
        #[allow(clippy::cast_possible_truncation)]
        buf.push((v as u8) | 0x80);
        v >>= 7;
    }
    #[allow(clippy::cast_possible_truncation)]
    buf.push(v as u8);
}

fn encode_key(tag: u32, wire: WireType, buf: &mut Vec<u8>) {
    let wt: u64 = match wire {
        WireType::Varint => 0,
        WireType::Fixed64 => 1,
        WireType::Len => 2,
        WireType::Fixed32 => 5,
    };
    encode_varint((u64::from(tag) << 3) | wt, buf);
}

fn encode_len_delimited(tag: u32, bytes: &[u8], buf: &mut Vec<u8>) {
    encode_key(tag, WireType::Len, buf);
    encode_varint(bytes.len() as u64, buf);
    buf.extend_from_slice(bytes);
}

/// Cursor over an encoded message.
#[derive(Debug)]
pub struct Decoder<'a> {
    buf: &'a [u8],
    depth: u32,
}

impl<'a> Decoder<'a> {
    /// Decoder over `buf` at nesting depth 0.
    #[must_use]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, depth: 0 }
    }

    /// Whether every byte has been consumed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Reads one varint.
    ///
    /// # Errors
    /// Truncated or over-long (> 10 byte) varints.
    pub fn read_varint(&mut self) -> Result<u64, DecodeError> {
        let mut out = 0u64;
        for (i, &b) in self.buf.iter().enumerate().take(10) {
            out |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                self.buf = self.buf.get(i + 1..).unwrap_or_default();
                return Ok(out);
            }
        }
        Err(DecodeError("truncated or over-long varint"))
    }

    /// Reads a field key.
    ///
    /// # Errors
    /// Zero tags, group wire types (3/4) and unknown wire types.
    pub fn read_key(&mut self) -> Result<(u32, WireType), DecodeError> {
        let key = self.read_varint()?;
        let tag = u32::try_from(key >> 3).map_err(|_e| DecodeError("tag out of range"))?;
        if tag == 0 {
            return Err(DecodeError("zero field tag"));
        }
        let wire = match key & 7 {
            0 => WireType::Varint,
            1 => WireType::Fixed64,
            2 => WireType::Len,
            5 => WireType::Fixed32,
            _ => return Err(DecodeError("unsupported wire type")),
        };
        Ok((tag, wire))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (head, tail) = self
            .buf
            .split_at_checked(n)
            .ok_or(DecodeError("truncated field"))?;
        self.buf = tail;
        Ok(head)
    }

    /// Reads one length-delimited payload.
    ///
    /// # Errors
    /// Truncated payloads.
    pub fn read_len_delimited(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = self.read_varint()?;
        let len = usize::try_from(len).map_err(|_e| DecodeError("length out of range"))?;
        self.take(len)
    }

    /// Reads one little-endian 64-bit value.
    ///
    /// # Errors
    /// Truncated payloads.
    pub fn read_fixed64(&mut self) -> Result<u64, DecodeError> {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(bytes))
    }

    /// Skips one field value of wire type `wire`.
    ///
    /// # Errors
    /// Truncated payloads.
    pub fn skip(&mut self, wire: WireType) -> Result<(), DecodeError> {
        match wire {
            WireType::Varint => self.read_varint().map(drop),
            WireType::Fixed64 => self.take(8).map(drop),
            WireType::Fixed32 => self.take(4).map(drop),
            WireType::Len => self.read_len_delimited().map(drop),
        }
    }

    fn nested(&self, buf: &'a [u8]) -> Result<Decoder<'a>, DecodeError> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeError("message nesting too deep"));
        }
        Ok(Decoder {
            buf,
            depth: self.depth + 1,
        })
    }
}

/// A proto3 message.
pub trait Message: Default + Sized {
    /// Appends the encoded fields (no length prefix).
    fn encode_raw(&self, buf: &mut Vec<u8>);

    /// Merges one field whose key has already been read.
    ///
    /// # Errors
    /// Malformed field payloads.
    fn merge_field(
        &mut self,
        tag: u32,
        wire: WireType,
        dec: &mut Decoder<'_>,
    ) -> Result<(), DecodeError>;

    /// Encodes into a fresh buffer.
    fn encode_to_vec(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.encode_raw(&mut buf);
        buf
    }

    /// Merges every field of `dec` into `self`.
    ///
    /// # Errors
    /// Malformed payloads.
    fn merge(&mut self, dec: &mut Decoder<'_>) -> Result<(), DecodeError> {
        while !dec.is_empty() {
            let (tag, wire) = dec.read_key()?;
            self.merge_field(tag, wire, dec)?;
        }
        Ok(())
    }

    /// Decodes a complete message.
    ///
    /// # Errors
    /// Malformed payloads.
    fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut msg = Self::default();
        msg.merge(&mut Decoder::new(buf))?;
        Ok(msg)
    }
}

fn expect(wire: WireType, want: WireType) -> Result<(), DecodeError> {
    if wire == want {
        Ok(())
    } else {
        Err(DecodeError("unexpected wire type for field"))
    }
}

fn read_string(dec: &mut Decoder<'_>) -> Result<String, DecodeError> {
    let bytes = dec.read_len_delimited()?;
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_e| DecodeError("string field is not UTF-8"))
}

/// Per-kind field codecs used by [`proto_message!`](crate::proto_message).
///
/// proto3 implicit presence: scalar defaults (`""`, `false`, `0`) and empty
/// repeated/map fields are not emitted.
#[allow(clippy::trivially_copy_pass_by_ref)]
pub mod field {
    use super::{
        BTreeMap, DecodeError, Decoder, Message, WireType, encode_key, encode_len_delimited,
        encode_varint, expect, read_string,
    };

    /// `string`.
    pub mod string {
        use super::{DecodeError, Decoder, WireType, encode_len_delimited, expect, read_string};

        /// Encodes a non-empty string.
        pub fn encode(tag: u32, v: &str, buf: &mut Vec<u8>) {
            if !v.is_empty() {
                encode_len_delimited(tag, v.as_bytes(), buf);
            }
        }

        /// Decodes (last value wins).
        ///
        /// # Errors
        /// Wrong wire type / non-UTF-8.
        pub fn merge(
            v: &mut String,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            expect(wire, WireType::Len)?;
            *v = read_string(dec)?;
            Ok(())
        }
    }

    /// `bytes`.
    pub mod bytes {
        use super::{DecodeError, Decoder, WireType, encode_len_delimited, expect};

        /// Encodes a non-empty byte slice.
        pub fn encode(tag: u32, v: &[u8], buf: &mut Vec<u8>) {
            if !v.is_empty() {
                encode_len_delimited(tag, v, buf);
            }
        }

        /// Decodes (last value wins).
        ///
        /// # Errors
        /// Wrong wire type or truncated buffer.
        pub fn merge(
            v: &mut Vec<u8>,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            expect(wire, WireType::Len)?;
            *v = dec.read_len_delimited()?.to_vec();
            Ok(())
        }
    }

    /// `bool`.
    pub mod boolean {
        use super::{DecodeError, Decoder, WireType, encode_key, encode_varint, expect};

        /// Encodes `true` only.
        pub fn encode(tag: u32, v: &bool, buf: &mut Vec<u8>) {
            if *v {
                encode_key(tag, WireType::Varint, buf);
                encode_varint(1, buf);
            }
        }

        /// Decodes.
        ///
        /// # Errors
        /// Wrong wire type.
        pub fn merge(
            v: &mut bool,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            expect(wire, WireType::Varint)?;
            *v = dec.read_varint()? != 0;
            Ok(())
        }
    }

    /// `int64`.
    pub mod int64 {
        use super::{DecodeError, Decoder, WireType, encode_key, encode_varint, expect};

        /// Encodes non-zero values (two's complement varint).
        pub fn encode(tag: u32, v: &i64, buf: &mut Vec<u8>) {
            if *v != 0 {
                encode_key(tag, WireType::Varint, buf);
                #[allow(clippy::cast_sign_loss)]
                encode_varint(*v as u64, buf);
            }
        }

        /// Decodes.
        ///
        /// # Errors
        /// Wrong wire type.
        pub fn merge(
            v: &mut i64,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            expect(wire, WireType::Varint)?;
            #[allow(clippy::cast_possible_wrap)]
            {
                *v = dec.read_varint()? as i64;
            }
            Ok(())
        }
    }

    /// `uint64`.
    pub mod uint64 {
        use super::{DecodeError, Decoder, WireType, encode_key, encode_varint, expect};

        /// Encodes non-zero values.
        pub fn encode(tag: u32, v: &u64, buf: &mut Vec<u8>) {
            if *v != 0 {
                encode_key(tag, WireType::Varint, buf);
                encode_varint(*v, buf);
            }
        }

        /// Decodes.
        ///
        /// # Errors
        /// Wrong wire type.
        pub fn merge(
            v: &mut u64,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            expect(wire, WireType::Varint)?;
            *v = dec.read_varint()?;
            Ok(())
        }
    }

    /// `double`, held as its bits so that messages stay `Eq`.
    pub mod double_bits {
        use super::{DecodeError, Decoder, WireType, encode_key, expect};

        /// Encodes every value but `+0.0`.
        pub fn encode(tag: u32, bits: &u64, buf: &mut Vec<u8>) {
            if *bits != 0 {
                encode_key(tag, WireType::Fixed64, buf);
                buf.extend_from_slice(&bits.to_le_bytes());
            }
        }

        /// Decodes.
        ///
        /// # Errors
        /// Wrong wire type or a truncated value.
        pub fn merge(
            bits: &mut u64,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            expect(wire, WireType::Fixed64)?;
            *bits = dec.read_fixed64()?;
            Ok(())
        }
    }

    /// `repeated int64` (proto3 packed encoding; accepts both packed and unpacked on decode).
    pub mod int64s {
        use super::{DecodeError, Decoder, WireType, encode_key, encode_varint};

        /// Encodes non-empty slices as a proto3 packed varint field.
        pub fn encode(tag: u32, v: &[i64], buf: &mut Vec<u8>) {
            if v.is_empty() {
                return;
            }
            let mut packed = Vec::with_capacity(v.len() * 2);
            for &item in v {
                #[allow(clippy::cast_sign_loss)]
                encode_varint(item as u64, &mut packed);
            }
            encode_key(tag, WireType::Len, buf);
            encode_varint(packed.len() as u64, buf);
            buf.extend_from_slice(&packed);
        }

        /// Decodes either packed (`Len`) or unpacked (`Varint`) elements.
        ///
        /// # Errors
        /// Wrong wire type or truncated varint.
        pub fn merge(
            v: &mut Vec<i64>,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            match wire {
                WireType::Varint => {
                    #[allow(clippy::cast_possible_wrap)]
                    v.push(dec.read_varint()? as i64);
                    Ok(())
                }
                WireType::Len => {
                    let bytes = dec.read_len_delimited()?;
                    let mut inner = dec.nested(bytes)?;
                    while !inner.is_empty() {
                        #[allow(clippy::cast_possible_wrap)]
                        v.push(inner.read_varint()? as i64);
                    }
                    Ok(())
                }
                WireType::Fixed64 | WireType::Fixed32 => {
                    Err(DecodeError("unexpected wire type for field"))
                }
            }
        }
    }

    /// `uint32`.
    pub mod uint32 {
        use super::{DecodeError, Decoder, WireType, encode_key, encode_varint, expect};

        /// Encodes non-zero values.
        pub fn encode(tag: u32, v: &u32, buf: &mut Vec<u8>) {
            if *v != 0 {
                encode_key(tag, WireType::Varint, buf);
                encode_varint(u64::from(*v), buf);
            }
        }

        /// Decodes (truncating like every protobuf runtime).
        ///
        /// # Errors
        /// Wrong wire type.
        pub fn merge(
            v: &mut u32,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            expect(wire, WireType::Varint)?;
            #[allow(clippy::cast_possible_truncation)]
            {
                *v = dec.read_varint()? as u32;
            }
            Ok(())
        }
    }

    /// `int32` and enums.
    pub mod int32 {
        use super::{DecodeError, Decoder, WireType, encode_key, encode_varint, expect};

        /// Encodes non-zero values (negative values sign-extend to 10 bytes).
        pub fn encode(tag: u32, v: &i32, buf: &mut Vec<u8>) {
            if *v != 0 {
                encode_key(tag, WireType::Varint, buf);
                #[allow(clippy::cast_sign_loss)]
                encode_varint(i64::from(*v) as u64, buf);
            }
        }

        /// Decodes (truncating like every protobuf runtime).
        ///
        /// # Errors
        /// Wrong wire type.
        pub fn merge(
            v: &mut i32,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            expect(wire, WireType::Varint)?;
            #[allow(clippy::cast_possible_truncation)]
            {
                *v = dec.read_varint()? as i32;
            }
            Ok(())
        }
    }

    /// Singular embedded message (`Option<M>`, also used for `oneof` arms).
    pub mod message {
        use super::{DecodeError, Decoder, Message, WireType, encode_len_delimited, expect};

        /// Encodes `Some` (even if empty: presence is significant).
        pub fn encode<M: Message>(tag: u32, v: &Option<M>, buf: &mut Vec<u8>) {
            if let Some(m) = v {
                encode_present(tag, m, buf);
            }
        }

        /// Encodes a present message (a set `oneof` arm).
        pub fn encode_present<M: Message>(tag: u32, m: &M, buf: &mut Vec<u8>) {
            encode_len_delimited(tag, &m.encode_to_vec(), buf);
        }

        /// Decodes, merging into an existing value like upstream runtimes.
        ///
        /// # Errors
        /// Malformed payloads.
        pub fn merge<M: Message>(
            v: &mut Option<M>,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            expect(wire, WireType::Len)?;
            let bytes = dec.read_len_delimited()?;
            let mut inner = dec.nested(bytes)?;
            v.get_or_insert_with(M::default).merge(&mut inner)
        }
    }

    /// `repeated` embedded message.
    pub mod messages {
        use super::{DecodeError, Decoder, Message, WireType, encode_len_delimited, expect};

        /// Encodes every element.
        pub fn encode<M: Message>(tag: u32, v: &[M], buf: &mut Vec<u8>) {
            for m in v {
                encode_len_delimited(tag, &m.encode_to_vec(), buf);
            }
        }

        /// Decodes one element.
        ///
        /// # Errors
        /// Malformed payloads.
        pub fn merge<M: Message>(
            v: &mut Vec<M>,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            expect(wire, WireType::Len)?;
            let bytes = dec.read_len_delimited()?;
            let mut inner = dec.nested(bytes)?;
            let mut m = M::default();
            m.merge(&mut inner)?;
            v.push(m);
            Ok(())
        }
    }

    /// `repeated string`.
    pub mod strings {
        use super::{DecodeError, Decoder, WireType, encode_len_delimited, expect, read_string};

        /// Encodes every element (including empty strings).
        pub fn encode(tag: u32, v: &[String], buf: &mut Vec<u8>) {
            for s in v {
                encode_len_delimited(tag, s.as_bytes(), buf);
            }
        }

        /// Decodes one element.
        ///
        /// # Errors
        /// Wrong wire type / non-UTF-8.
        pub fn merge(
            v: &mut Vec<String>,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            expect(wire, WireType::Len)?;
            v.push(read_string(dec)?);
            Ok(())
        }
    }

    /// `map<string, string>` (entries are `{1: key, 2: value}` messages).
    pub mod string_map {
        use super::{
            BTreeMap, DecodeError, Decoder, WireType, encode_key, encode_varint, expect,
            read_string,
        };

        /// Encodes entries in key order (deterministic output).
        pub fn encode(tag: u32, v: &BTreeMap<String, String>, buf: &mut Vec<u8>) {
            let mut entry = Vec::new();
            for (k, val) in v {
                entry.clear();
                super::string::encode(1, k, &mut entry);
                super::string::encode(2, val, &mut entry);
                encode_key(tag, WireType::Len, buf);
                encode_varint(entry.len() as u64, buf);
                buf.extend_from_slice(&entry);
            }
        }

        /// Decodes one entry (missing key/value default to `""`).
        ///
        /// # Errors
        /// Malformed entries.
        pub fn merge(
            v: &mut BTreeMap<String, String>,
            wire: WireType,
            dec: &mut Decoder<'_>,
        ) -> Result<(), DecodeError> {
            expect(wire, WireType::Len)?;
            let bytes = dec.read_len_delimited()?;
            let mut inner = dec.nested(bytes)?;
            let (mut key, mut value) = (String::new(), String::new());
            while !inner.is_empty() {
                match inner.read_key()? {
                    (1, WireType::Len) => key = read_string(&mut inner)?,
                    (2, WireType::Len) => value = read_string(&mut inner)?,
                    (_, wire) => inner.skip(wire)?,
                }
            }
            v.insert(key, value);
            Ok(())
        }
    }
}

/// Declares a proto3 message struct and its [`Message`] impl.
///
/// ```ignore
/// proto_message! {
///     /// Doc.
///     NodeUnstageVolumeRequest {
///         /// Doc.
///         1 => volume_id: String = string,
///         2 => staging_target_path: String = string,
///     }
/// }
/// ```
#[macro_export]
#[doc(hidden)]
macro_rules! proto_message {
    (
        @no_debug
        $(#[$meta:meta])*
        $name:ident {
            $(
                $(#[$fmeta:meta])*
                $tag:literal => $field:ident : $ty:ty = $kind:ident
            ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Default, PartialEq, Eq)]
        pub struct $name {
            $(
                $(#[$fmeta])*
                pub $field: $ty,
            )*
        }

        impl $crate::proto::Message for $name {
            #[allow(unused_variables)]
            fn encode_raw(&self, buf: &mut ::std::vec::Vec<u8>) {
                $( $crate::proto::field::$kind::encode($tag, &self.$field, buf); )*
            }

            #[allow(clippy::match_single_binding)]
            fn merge_field(
                &mut self,
                tag: u32,
                wire: $crate::proto::WireType,
                dec: &mut $crate::proto::Decoder<'_>,
            ) -> ::core::result::Result<(), $crate::proto::DecodeError> {
                match tag {
                    $( $tag => $crate::proto::field::$kind::merge(&mut self.$field, wire, dec), )*
                    _ => dec.skip(wire),
                }
            }
        }
    };
    (
        $(#[$meta:meta])*
        $name:ident {
            $(
                $(#[$fmeta:meta])*
                $tag:literal => $field:ident : $ty:ty = $kind:ident
            ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            $(
                $(#[$fmeta])*
                pub $field: $ty,
            )*
        }

        impl $crate::proto::Message for $name {
            #[allow(unused_variables)]
            fn encode_raw(&self, buf: &mut ::std::vec::Vec<u8>) {
                $( $crate::proto::field::$kind::encode($tag, &self.$field, buf); )*
            }

            #[allow(clippy::match_single_binding)]
            fn merge_field(
                &mut self,
                tag: u32,
                wire: $crate::proto::WireType,
                dec: &mut $crate::proto::Decoder<'_>,
            ) -> ::core::result::Result<(), $crate::proto::DecodeError> {
                match tag {
                    $( $tag => $crate::proto::field::$kind::merge(&mut self.$field, wire, dec), )*
                    _ => dec.skip(wire),
                }
            }
        }
    };
}

#[cfg(test)]
#[allow(unreachable_pub)]
mod tests {
    use super::*;

    crate::proto_message! {
        Inner {
            1 => s: String = string,
            2 => n: i64 = int64,
        }
    }

    crate::proto_message! {
        Outer {
            1 => inner: Option<Inner> = message,
            2 => list: Vec<Inner> = messages,
            3 => names: Vec<String> = strings,
            4 => map: BTreeMap<String, String> = string_map,
            5 => flag: bool = boolean,
            6 => e: i32 = int32,
        }
    }

    #[test]
    fn varint_roundtrip_edges() {
        for v in [0u64, 1, 127, 128, 300, u64::from(u32::MAX), u64::MAX] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            assert_eq!(Decoder::new(&buf).read_varint().unwrap(), v);
        }
        assert!(Decoder::new(&[0x80]).read_varint().is_err());
        assert!(Decoder::new(&[0xff; 11]).read_varint().is_err());
    }

    #[test]
    fn message_roundtrip_and_known_bytes() {
        let m = Outer {
            inner: Some(Inner {
                s: "a".into(),
                n: -1,
            }),
            list: vec![
                Inner::default(),
                Inner {
                    s: String::new(),
                    n: 5,
                },
            ],
            names: vec!["x".into(), String::new()],
            map: BTreeMap::from([("k".into(), "v".into())]),
            flag: true,
            e: -2,
        };
        let bytes = m.encode_to_vec();
        assert_eq!(Outer::decode(&bytes).unwrap(), m);
        // `{1: "abc"}` exactly as protoc would encode it.
        let inner = Inner {
            s: "abc".into(),
            n: 0,
        };
        assert_eq!(inner.encode_to_vec(), [0x0a, 3, b'a', b'b', b'c']);
    }

    #[test]
    fn unknown_fields_are_skipped() {
        // field 9 varint, field 10 fixed64, field 11 len, field 12 fixed32, then field 1.
        let mut buf = vec![
            0x48, 0x01, 0x51, 0, 0, 0, 0, 0, 0, 0, 0, 0x5a, 1, 0, 0x65, 0, 0, 0, 0,
        ];
        buf.extend_from_slice(&[0x0a, 1, b'z']);
        assert_eq!(Inner::decode(&buf).unwrap().s, "z");
    }

    #[test]
    fn malformed_inputs_fail() {
        assert!(Inner::decode(&[0x0a, 5, b'a']).is_err(), "truncated");
        assert!(Inner::decode(&[0x0b]).is_err(), "group wire type");
        assert!(
            Inner::decode(&[0x08, 0x01]).is_err(),
            "wrong wire type for string"
        );
        assert!(Inner::decode(&[0x0a, 1, 0xff]).is_err(), "non-utf8");
    }
}
