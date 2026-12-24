//! Extensions specific to the HTTP/2 protocol.

use crate::hpack::BytesStr;

use bytes::Bytes;
use std::fmt;

/// Represents the `:protocol` pseudo-header used by
/// the [Extended CONNECT Protocol].
///
/// [Extended CONNECT Protocol]: https://datatracker.ietf.org/doc/html/rfc8441#section-4
#[derive(Clone, Eq, PartialEq)]
pub struct Protocol {
    value: BytesStr,
}

impl Protocol {
    /// Converts a static string to a protocol name.
    pub const fn from_static(value: &'static str) -> Self {
        Self {
            value: BytesStr::from_static(value),
        }
    }

    /// Returns a str representation of the header.
    pub fn as_str(&self) -> &str {
        self.value.as_str()
    }

    pub(crate) fn try_from(bytes: Bytes) -> Result<Self, std::str::Utf8Error> {
        Ok(Self {
            value: BytesStr::try_from(bytes)?,
        })
    }
}

impl<'a> From<&'a str> for Protocol {
    fn from(value: &'a str) -> Self {
        Self {
            value: BytesStr::from(value),
        }
    }
}

impl AsRef<[u8]> for Protocol {
    fn as_ref(&self) -> &[u8] {
        self.value.as_ref()
    }
}

impl fmt::Debug for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.value.fmt(f)
    }
}

/// Serialization order for HTTP/2 pseudo-header fields inside a `HEADERS` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PseudoHeaderOrder {
    /// `:method`, `:scheme`, `:authority`, `:path` (upstream `h2` default).
    #[default]
    Msap,
    /// `:method`, `:authority`, `:scheme`, `:path` (Chromium / Chrome / Edge).
    Masp,
    /// `:method`, `:path`, `:authority`, `:scheme` (Firefox / NSS).
    Mpas,
    /// `:method`, `:scheme`, `:path`, `:authority` (Safari / WebKit).
    Mspa,
}

impl PseudoHeaderOrder {
    /// Parses compact specs (`"m,a,s,p"`, `"masp"`, `":method,:authority,:scheme,:path"`, etc.).
    pub fn from_spec(spec: &str) -> Option<Self> {
        let mut letters = String::with_capacity(4);
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.contains(',') || trimmed.contains(' ') || trimmed.contains(':') {
            for part in trimmed.split([',', ' ']) {
                let tok = part.trim().trim_start_matches(':').to_ascii_lowercase();
                if tok.is_empty() {
                    continue;
                }
                match tok.as_str() {
                    "m" | "method" => letters.push('m'),
                    "a" | "authority" => letters.push('a'),
                    "s" | "scheme" => letters.push('s'),
                    "p" | "path" => letters.push('p'),
                    _ => return None,
                }
            }
        } else {
            letters = trimmed.to_ascii_lowercase();
        }
        match letters.as_str() {
            "msap" => Some(Self::Msap),
            "masp" => Some(Self::Masp),
            "mpas" => Some(Self::Mpas),
            "mspa" => Some(Self::Mspa),
            _ => None,
        }
    }
}

/// Preserves the serialization order of regular HTTP/2 header fields inside HPACK encoding.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct HeaderOrder(std::sync::Arc<[http::HeaderName]>);

impl HeaderOrder {
    /// Creates a new `HeaderOrder` from a list of header names.
    pub fn new(order: Vec<http::HeaderName>) -> Self {
        Self(std::sync::Arc::from(order))
    }

    /// Creates a new `HeaderOrder` from a shared slice of header names.
    pub fn from_arc(order: std::sync::Arc<[http::HeaderName]>) -> Self {
        Self(order)
    }

    /// Returns the ordered header names slice.
    pub fn as_slice(&self) -> &[http::HeaderName] {
        &self.0
    }

    /// Returns `true` if no explicit header order is specified.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<http::HeaderName>> for HeaderOrder {
    fn from(order: Vec<http::HeaderName>) -> Self {
        Self::new(order)
    }
}
