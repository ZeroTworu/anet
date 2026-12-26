//! Reading and writing the vectors that TLS messages are made of (RFC 9846 section 3.4).

#[cfg(test)]
mod codec_test;

use crate::alert::{AlertDescription, ProtocolError, ProtocolResult};
use shared::error::{Error, Result};

/// The length field of a vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Prefix {
    U8 = 1,
    U16 = 2,
    U24 = 3,
}

/// Reads the fields of a message. Anything malformed gives `decode_error`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn bytes(&mut self, len: usize) -> ProtocolResult<&'a [u8]> {
        let (bytes, rest) = self.0.split_at_checked(len).ok_or(ProtocolError::new(
            AlertDescription::DecodeError,
            "message too short",
        ))?;
        self.0 = rest;
        Ok(bytes)
    }

    fn uint(&mut self, len: usize) -> ProtocolResult<u32> {
        Ok(self
            .bytes(len)?
            .iter()
            .fold(0, |number, byte| (number << 8) | u32::from(*byte)))
    }

    pub(crate) fn u8(&mut self) -> ProtocolResult<u8> {
        Ok(self.uint(1)? as u8)
    }

    pub(crate) fn u16(&mut self) -> ProtocolResult<u16> {
        Ok(self.uint(2)? as u16)
    }

    pub(crate) fn u32(&mut self) -> ProtocolResult<u32> {
        self.uint(4)
    }

    /// A vector of any length.
    pub(crate) fn vector(&mut self, prefix: Prefix) -> ProtocolResult<&'a [u8]> {
        let len = self.uint(prefix as usize)? as usize;
        self.bytes(len)
    }

    /// A vector that may not be empty.
    pub(crate) fn nonempty_vector(&mut self, prefix: Prefix) -> ProtocolResult<&'a [u8]> {
        let vector = self.vector(prefix)?;
        if vector.is_empty() {
            return Err(ProtocolError::new(
                AlertDescription::DecodeError,
                "empty vector",
            ));
        }
        Ok(vector)
    }

    /// A vector of at least one 16-bit code point.
    pub(crate) fn code_points(&mut self, prefix: Prefix) -> ProtocolResult<Vec<u16>> {
        let mut vector = Reader(self.nonempty_vector(prefix)?);
        let mut code_points = vec![];
        while !vector.is_empty() {
            code_points.push(vector.u16()?);
        }
        Ok(code_points)
    }

    /// Checks that nothing is left over (RFC 9846 section 4.3).
    pub(crate) fn finish(self) -> ProtocolResult<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(ProtocolError::new(
                AlertDescription::DecodeError,
                "bytes left over",
            ))
        }
    }
}

/// Appends a vector.
///
/// # Errors
///
/// Fails if it is too long for its length field.
pub(crate) fn put_vector(out: &mut Vec<u8>, prefix: Prefix, vector: &[u8]) -> Result<()> {
    let prefix = prefix as usize;
    let len = vector.len().to_be_bytes();
    let (unused, len) = len.split_at(len.len() - prefix);
    if unused.iter().any(|byte| *byte != 0) {
        return Err(Error::ErrLengthMismatch);
    }
    out.extend(len);
    out.extend(vector);
    Ok(())
}

/// Appends a vector of 16-bit code points.
///
/// # Errors
///
/// Fails if it is too long for its length field.
pub(crate) fn put_code_points(
    out: &mut Vec<u8>,
    prefix: Prefix,
    code_points: impl IntoIterator<Item = u16>,
) -> Result<()> {
    let vector: Vec<u8> = code_points.into_iter().flat_map(u16::to_be_bytes).collect();
    put_vector(out, prefix, &vector)
}
