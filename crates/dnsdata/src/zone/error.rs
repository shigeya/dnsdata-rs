use std::fmt;

use crate::{types, wire};

/// Errors returned by [`crate::zone`]. The variants stand for the
/// sentinel errors of dnsdata-go's `zone` package; use the `is_*`
/// methods where Go code would use `errors.Is`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Presentation-form text that cannot be parsed (Go
    /// `ErrPresentationFormat`).
    PresentationFormat(String),
    /// A class or type mnemonic that is not known. Go wraps both
    /// `ErrPresentationFormat` and the `types` error.
    Mnemonic(types::Error),
    /// RDATA whose structure or values are invalid (Go `ErrRDataFormat`).
    RData(String),
    /// An owner name that cannot be encoded.
    Name(wire::Error),
    /// Invalid arguments to [`crate::zone::match_opkey_spki`] (Go
    /// `ErrOPKEYMatch`).
    OpkeyMatch(String),
}

impl Error {
    /// Whether this is a presentation-form error (Go
    /// `ErrPresentationFormat`).
    pub fn is_presentation_format(&self) -> bool {
        matches!(self, Self::PresentationFormat(_) | Self::Mnemonic(_))
    }

    /// Whether this is an RDATA format error (Go `ErrRDataFormat`).
    pub fn is_rdata_format(&self) -> bool {
        matches!(self, Self::RData(_))
    }

    /// The `types` error behind an unknown mnemonic, if that is what
    /// this is.
    pub fn types_error(&self) -> Option<&types::Error> {
        match self {
            Self::Mnemonic(e) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PresentationFormat(d) => write!(f, "zone presentation format error: {d}"),
            Self::Mnemonic(e) => write!(f, "zone presentation format error: {e}"),
            Self::RData(d) => write!(f, "zone rdata format error: {d}"),
            Self::Name(e) => e.fmt(f),
            Self::OpkeyMatch(d) => write!(f, "zone OPKEY match: {d}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Mnemonic(e) => Some(e),
            Self::Name(e) => Some(e),
            _ => None,
        }
    }
}

/// A presentation-form error.
pub(super) fn presentation(detail: impl Into<String>) -> Error {
    Error::PresentationFormat(detail.into())
}

/// An RDATA format error.
pub(super) fn rdata(detail: impl Into<String>) -> Error {
    Error::RData(detail.into())
}
