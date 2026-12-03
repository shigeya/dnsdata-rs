use std::fmt;

/// Errors returned by the lookup functions in [`crate::types`].
///
/// The variants stand for the sentinel errors of dnsdata-go's `types`
/// package. Use the `is_*` methods where Go code would use `errors.Is`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An opcode value or mnemonic not assigned by IANA.
    UnknownOpCode(String),
    /// An rcode value or mnemonic not assigned by IANA.
    UnknownRCode(String),
    /// An RR type value or mnemonic this library does not know.
    UnknownRRType(String),
    /// An RR class value or mnemonic this library does not know.
    UnknownRRClass(String),
    /// A DNSSEC algorithm value or mnemonic not assigned by IANA.
    UnknownAlgo(String),
}

impl Error {
    /// Whether this is an unknown RR type (Go `ErrUnknownRRType`).
    pub fn is_unknown_rr_type(&self) -> bool {
        matches!(self, Self::UnknownRRType(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownOpCode(d) => write!(f, "unknown opcode: {d}"),
            Self::UnknownRCode(d) => write!(f, "unknown rcode: {d}"),
            Self::UnknownRRType(d) => write!(f, "unknown rr type: {d}"),
            Self::UnknownRRClass(d) => write!(f, "unknown rr class: {d}"),
            Self::UnknownAlgo(d) => write!(f, "unknown dnssec algorithm: {d}"),
        }
    }
}

impl std::error::Error for Error {}
