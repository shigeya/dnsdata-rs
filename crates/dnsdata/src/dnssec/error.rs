use std::fmt;

use crate::{wire, zone};

/// Errors returned by [`crate::dnssec`]. The variants stand for the
/// sentinel errors of dnsdata-go's `dnssec` package; use the `is_*`
/// methods where Go code would use `errors.Is`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A generic DNSSEC error (Go `ErrDNSSEC`).
    Dnssec(String),
    /// Presentation-form text that cannot be parsed (Go
    /// `ErrPresentationFormat`).
    PresentationFormat(String),
    /// An algorithm or digest type that is known but not implemented
    /// (Go `ErrUnsupportedAlgorithm`).
    UnsupportedAlgorithm(String),
    /// DNSKEY RDATA that does not fit its algorithm (Go `ErrInvalidKey`).
    InvalidKey(String),
    /// An RRSIG signature whose length or form does not fit its
    /// algorithm (Go `ErrInvalidSignature`).
    InvalidSignature(String),
    /// A trust-anchor document that does not decode or encode (Go
    /// `ErrAnchors`).
    Anchors(String),
    /// A name that cannot be encoded.
    Name(wire::Error),
    /// An error from the `zone` module (a record that does not encode).
    Zone(zone::Error),
    /// Several errors met together (Go `errors.Join`).
    Joined(Vec<Error>),
    /// An error dnsdata-go returns without a sentinel (an NSEC3 owner
    /// label that is not base32hex).
    Other(String),
}

impl Error {
    /// Whether this is, or joins, a presentation-form error.
    pub fn is_presentation_format(&self) -> bool {
        self.any(|e| matches!(e, Self::PresentationFormat(_)))
    }

    /// Whether this is, or joins, an unsupported-algorithm error.
    pub fn is_unsupported_algorithm(&self) -> bool {
        self.any(|e| matches!(e, Self::UnsupportedAlgorithm(_)))
    }

    /// Whether this is, or joins, an invalid-key error.
    pub fn is_invalid_key(&self) -> bool {
        self.any(|e| matches!(e, Self::InvalidKey(_)))
    }

    /// Whether this is, or joins, an invalid-signature error.
    pub fn is_invalid_signature(&self) -> bool {
        self.any(|e| matches!(e, Self::InvalidSignature(_)))
    }

    /// Whether this is, or joins, a trust-anchor error.
    pub fn is_anchors(&self) -> bool {
        self.any(|e| matches!(e, Self::Anchors(_)))
    }

    fn any(&self, pred: impl Fn(&Error) -> bool + Copy) -> bool {
        match self {
            Self::Joined(all) => all.iter().any(|e| e.any(pred)),
            e => pred(e),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dnssec(d) => write!(f, "dnssec error: {d}"),
            Self::PresentationFormat(d) => write!(f, "dnssec presentation format error: {d}"),
            Self::UnsupportedAlgorithm(d) => write!(f, "unsupported dnssec algorithm: {d}"),
            Self::InvalidKey(d) => write!(f, "invalid dnssec key: {d}"),
            Self::InvalidSignature(d) => write!(f, "invalid dnssec signature: {d}"),
            Self::Anchors(d) => write!(f, "root anchors error: {d}"),
            Self::Name(e) => e.fmt(f),
            Self::Zone(e) => e.fmt(f),
            Self::Other(d) => f.write_str(d),
            Self::Joined(all) => {
                let lines: Vec<String> = all.iter().map(ToString::to_string).collect();
                f.write_str(&lines.join("\n"))
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Name(e) => Some(e),
            Self::Zone(e) => Some(e),
            _ => None,
        }
    }
}

impl From<wire::Error> for Error {
    fn from(e: wire::Error) -> Self {
        Self::Name(e)
    }
}

impl From<zone::Error> for Error {
    fn from(e: zone::Error) -> Self {
        Self::Zone(e)
    }
}

/// A presentation-form error.
pub(super) fn presentation(detail: impl Into<String>) -> Error {
    Error::PresentationFormat(detail.into())
}

/// `a` and `b` together, as Go's `errors.Join` gives them: `None` when
/// both are `None`, the one error when only one is set.
pub(super) fn join(a: Option<Error>, b: Option<Error>) -> Option<Error> {
    match (a, b) {
        (Some(a), Some(b)) => Some(Error::Joined(vec![a, b])),
        (a, b) => a.or(b),
    }
}
