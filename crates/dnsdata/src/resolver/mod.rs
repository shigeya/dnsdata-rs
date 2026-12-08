//! The response shape every DNS resolver backend returns, and the error a
//! backend reports when it gets no response.
//!
//! Mirrors dnsdata-go's `resolver` package. Backends fill [`Response`]
//! from the header and the answer and authority sections. RCODE
//! classification is left to the caller: a transport failure (network,
//! parse, HTTP) is an [`Error`], while a parsed response, including
//! SERVFAIL, NXDOMAIN and any other non-zero RCODE, is a [`Response`]
//! with [`Response::rcode`] set.
//!
//! The network backends live outside this crate, which never touches a
//! socket. [`memory`] is an in-memory authority for tests and offline
//! validation.

pub mod memory;
pub mod message;

use std::fmt;

use crate::zone::ResourceRecord;

/// The structured return of one resolver query: the answer and
/// authority records, and two header fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Response {
    /// The records of the answer and authority sections.
    pub records: Vec<ResourceRecord>,
    /// The responder's "I validated this" claim (RFC 4035 §3); only
    /// trustworthy on a channel you trust.
    pub ad: bool,
    /// The low 4 bits of the response flags (RFC 1035 §4.1.1): 0 is
    /// NOERROR, 3 NXDOMAIN, 2 SERVFAIL, …
    pub rcode: u8,
}

/// A query that got no usable response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The query ran out of time, or was cancelled (dnsdata-go's
    /// `context.DeadlineExceeded` and `context.Canceled`).
    Timeout(String),
    /// Any other transport failure: network, parse, HTTP, …
    Transport(String),
}

impl Error {
    /// Whether this is [`Error::Timeout`].
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout(m) => write!(f, "resolver: timed out: {m}"),
            Self::Transport(m) => write!(f, "resolver: {m}"),
        }
    }
}

impl std::error::Error for Error {}
