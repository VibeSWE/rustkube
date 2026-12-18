//! Zero-dependency protobuf wire-format reader and writer primitives.

use kctl_dyndoc::ScratchBuf;

use crate::error::{WireError, WireErrorKind, err_cold};

/// Protobuf wire type tag (3-bit field in a field key).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum WireType {
    /// Varint (`int32`, `int64`, `uint64`, `bool`, `enum`).
    Varint,
    /// 64-bit fixed value (`fixed64`, `sfixed64`, `double`).
    Fixed64,
    /// Length-delimited payload (`string`, `bytes`, embedded message).
    LengthDelimited,
    /// 32-bit fixed value (`fixed32`, `sfixed32`, `float`).
    Fixed32,
}

impl WireType {
    /// Returns the wire-type number stored in the low 3 bits of a field key.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Varint => 0,
            Self::Fixed64 => 1,
            Self::LengthDelimited => 2,
            Self::Fixed32 => 5,
        }
    }

    /// Decodes a 3-bit wire-type number.
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Varint),
            1 => Some(Self::Fixed64),
            2 => Some(Self::LengthDelimited),
            5 => Some(Self::Fixed32),
            _ => None,
        }
    }
}

/// Returns the number of bytes required to encode `value` as a varint.
#[must_use]
pub(crate) const fn varint_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Borrowing, bounds-checked protobuf wire reader.
#[derive(Copy, Clone, Debug)]
pub struct ProtoReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    /// Creates a reader positioned at the start of `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// Returns the current byte offset within the input buffer.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Returns the number of unread bytes.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    /// Returns `true` when no unread bytes remain.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    /// Reads `len` bytes and advances the cursor.
    ///
    /// # Errors
    /// Returns [`WireErrorKind::Truncated`] when fewer than `len` bytes remain.
    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(len).ok_or_else(|| {
            err_cold(
                WireErrorKind::Truncated,
                self.pos,
                "protobuf field length overflows address space",
            )
        })?;
        let slice = self.bytes.get(self.pos..end).ok_or_else(|| {
            err_cold(
                WireErrorKind::Truncated,
                self.pos,
                "truncated protobuf field payload",
            )
        })?;
        self.pos = end;
        Ok(slice)
    }

    /// Decodes a base-128 varint (up to 10 bytes / 64 bits).
    ///
    /// # Errors
    /// Returns [`WireErrorKind::Truncated`] at end of input and
    /// [`WireErrorKind::VarintOverflow`] for encodings wider than 64 bits.
    pub fn read_varint(&mut self) -> Result<u64, WireError> {
        let start = self.pos;
        let mut value = 0u64;
        for index in 0..10u32 {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return Err(err_cold(
                    WireErrorKind::Truncated,
                    start,
                    "truncated protobuf varint",
                ));
            };
            self.pos += 1;
            if index == 9 && byte > 1 {
                return Err(err_cold(
                    WireErrorKind::VarintOverflow,
                    start,
                    "protobuf varint exceeds 64 bits",
                ));
            }
            let shift = index * 7;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(err_cold(
            WireErrorKind::VarintOverflow,
            start,
            "protobuf varint exceeds 64 bits",
        ))
    }

    /// Decodes a zigzag-encoded signed varint (`sint32` / `sint64`).
    ///
    /// # Errors
    /// Propagates varint decoding failures.
    pub fn read_sint(&mut self) -> Result<i64, WireError> {
        let raw = self.read_varint()?;
        let half = i64::try_from(raw >> 1).unwrap_or(i64::MAX);
        if raw & 1 == 0 { Ok(half) } else { Ok(!half) }
    }

    /// Reads a little-endian 32-bit fixed value.
    ///
    /// # Errors
    /// Returns [`WireErrorKind::Truncated`] when fewer than 4 bytes remain.
    pub fn read_fixed32(&mut self) -> Result<u32, WireError> {
        let bytes = self.read_exact(4)?;
        let mut buffer = [0u8; 4];
        buffer.copy_from_slice(bytes);
        Ok(u32::from_le_bytes(buffer))
    }

    /// Reads a little-endian 64-bit fixed value.
    ///
    /// # Errors
    /// Returns [`WireErrorKind::Truncated`] when fewer than 8 bytes remain.
    pub fn read_fixed64(&mut self) -> Result<u64, WireError> {
        let bytes = self.read_exact(8)?;
        let mut buffer = [0u8; 8];
        buffer.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(buffer))
    }

    /// Reads a length-prefixed length (the varint preceding a delimited payload).
    ///
    /// # Errors
    /// Propagates varint failures or returns [`WireErrorKind::InvalidField`] when
    /// the length does not fit in `usize`.
    pub fn read_length(&mut self) -> Result<usize, WireError> {
        let raw = self.read_varint()?;
        usize::try_from(raw).map_err(|_err| {
            err_cold(
                WireErrorKind::InvalidField,
                self.pos,
                "length-delimited field length exceeds address space",
            )
        })
    }

    /// Reads a length-delimited byte slice borrowed from the input.
    ///
    /// # Errors
    /// Propagates varint/truncation failures.
    pub fn read_bytes(&mut self) -> Result<&'a [u8], WireError> {
        let len = self.read_length()?;
        self.read_exact(len)
    }

    /// Reads a length-delimited UTF-8 string borrowed from the input.
    ///
    /// # Errors
    /// Returns [`WireErrorKind::InvalidUtf8`] when the payload is not UTF-8.
    pub fn read_string(&mut self) -> Result<&'a str, WireError> {
        let offset = self.pos;
        let bytes = self.read_bytes()?;
        core::str::from_utf8(bytes).map_err(|_err| {
            err_cold(
                WireErrorKind::InvalidUtf8,
                offset,
                "protobuf string field is not valid UTF-8",
            )
        })
    }

    /// Reads a varint as a boolean.
    ///
    /// # Errors
    /// Propagates varint decoding failures.
    pub fn read_bool(&mut self) -> Result<bool, WireError> {
        Ok(self.read_varint()? != 0)
    }

    /// Reads a field key as `(field_number, wire_type)`.
    ///
    /// # Errors
    /// Returns [`WireErrorKind::InvalidField`] for field number 0 or overflow and
    /// [`WireErrorKind::InvalidWireType`] for groups and reserved wire types.
    pub fn read_key(&mut self) -> Result<(u32, WireType), WireError> {
        let offset = self.pos;
        let raw = self.read_varint()?;
        let field = raw >> 3;
        let wire = raw & 0x07;
        if field == 0 || field > u64::from(u32::MAX) {
            return Err(err_cold(
                WireErrorKind::InvalidField,
                offset,
                "invalid protobuf field number",
            ));
        }
        let wire_u8 = u8::try_from(wire).unwrap_or(0xff);
        let wire_type = WireType::from_u8(wire_u8).ok_or_else(|| {
            err_cold(
                WireErrorKind::InvalidWireType,
                offset,
                "unsupported protobuf wire type",
            )
        })?;
        let field = u32::try_from(field).unwrap_or(u32::MAX);
        Ok((field, wire_type))
    }

    /// Alias for [`Self::read_key`].
    ///
    /// # Errors
    /// Propagates field-key decoding failures.
    pub fn read_tag(&mut self) -> Result<(u32, WireType), WireError> {
        self.read_key()
    }

    /// Reads the next field key, or returns `None` at end of input.
    ///
    /// # Errors
    /// Propagates field-key decoding failures.
    pub fn next_field(&mut self) -> Result<Option<(u32, WireType)>, WireError> {
        if self.is_empty() {
            Ok(None)
        } else {
            self.read_key().map(Some)
        }
    }

    /// Skips one field payload of the given wire type.
    ///
    /// # Errors
    /// Propagates truncation or invalid-length failures.
    pub fn skip_field(&mut self, wire_type: WireType) -> Result<(), WireError> {
        match wire_type {
            WireType::Varint => {
                let _value = self.read_varint()?;
                Ok(())
            }
            WireType::Fixed64 => {
                let _value = self.read_fixed64()?;
                Ok(())
            }
            WireType::LengthDelimited => {
                let _value = self.read_bytes()?;
                Ok(())
            }
            WireType::Fixed32 => {
                let _value = self.read_fixed32()?;
                Ok(())
            }
        }
    }
}

/// Zero-allocation protobuf writer that appends directly into a [`ScratchBuf`].
pub struct ProtoWriter<'a> {
    out: &'a mut ScratchBuf,
}

impl<'a> ProtoWriter<'a> {
    /// Creates a writer appending to `out`.
    pub const fn new(out: &'a mut ScratchBuf) -> Self {
        Self { out }
    }

    /// Appends raw bytes without framing.
    pub fn write_raw_bytes(&mut self, bytes: &[u8]) {
        self.out.push_bytes(bytes);
    }

    /// Appends a base-128 varint.
    pub fn write_varint(&mut self, mut value: u64) {
        loop {
            let low = u8::try_from(value & 0x7f).unwrap_or(0);
            value >>= 7;
            if value == 0 {
                self.out.push_byte(low);
                break;
            }
            self.out.push_byte(low | 0x80);
        }
    }

    /// Appends a zigzag-encoded signed varint.
    pub fn write_sint(&mut self, value: i64) {
        let encoded = (value.wrapping_shl(1) ^ (value >> 63)) as u64;
        self.write_varint(encoded);
    }

    /// Appends a field key `(field_number << 3) | wire_type`.
    pub fn write_tag(&mut self, field: u32, wire_type: WireType) {
        let key = (u64::from(field) << 3) | u64::from(wire_type.as_u8());
        self.write_varint(key);
    }

    /// Appends a length-prefixed byte payload (without a field tag).
    pub fn write_length_prefixed(&mut self, bytes: &[u8]) {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.write_varint(len);
        self.out.push_bytes(bytes);
    }

    /// Appends a length-delimited byte field.
    pub fn write_bytes_field(&mut self, field: u32, bytes: &[u8]) {
        self.write_tag(field, WireType::LengthDelimited);
        self.write_length_prefixed(bytes);
    }

    /// Appends a length-delimited string field.
    pub fn write_string_field(&mut self, field: u32, value: &str) {
        self.write_bytes_field(field, value.as_bytes());
    }

    /// Appends a varint field.
    pub fn write_u64_field(&mut self, field: u32, value: u64) {
        self.write_tag(field, WireType::Varint);
        self.write_varint(value);
    }

    /// Appends a signed zigzag varint field.
    pub fn write_sint_field(&mut self, field: u32, value: i64) {
        self.write_tag(field, WireType::Varint);
        self.write_sint(value);
    }

    /// Appends a boolean varint field.
    pub fn write_bool_field(&mut self, field: u32, value: bool) {
        self.write_u64_field(field, u64::from(value));
    }

    /// Appends a fixed32 field.
    pub fn write_fixed32_field(&mut self, field: u32, value: u32) {
        self.write_tag(field, WireType::Fixed32);
        self.out.push_bytes(&value.to_le_bytes());
    }

    /// Appends a fixed64 field.
    pub fn write_fixed64_field(&mut self, field: u32, value: u64) {
        self.write_tag(field, WireType::Fixed64);
        self.out.push_bytes(&value.to_le_bytes());
    }
}
