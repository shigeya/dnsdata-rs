//! An append-only buffer for DNS wire data in big-endian byte order.

use std::cmp::Ordering;

/// An append-only buffer for assembling DNS wire-format data in
/// big-endian byte order. `Builder::default()` is ready to use.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Builder {
    buf: Vec<u8>,
}

impl Builder {
    /// A new, empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of octets accumulated so far.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Whether nothing has been appended.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Appends one octet.
    pub fn append_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Appends `v` in big-endian byte order.
    pub fn append_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Appends `v` in big-endian byte order.
    pub fn append_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Appends `p` verbatim.
    pub fn append_bytes(&mut self, p: &[u8]) {
        self.buf.extend_from_slice(p);
    }

    /// The accumulated octets.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// The accumulated octets, consuming the builder.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Lexicographic octet-wise comparison, the ordering of DNSSEC canonical
/// form (RFC 4034 §6.3).
pub fn compare_bytes(a: &[u8], b: &[u8]) -> Ordering {
    a.cmp(b)
}
