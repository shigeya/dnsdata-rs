//! The errors of the DoT client. Each variant stands for one of
//! dnsdata-go's sentinels in `resolver/dot`; the `is_*` methods answer
//! what `errors.Is` answers there, looking through
//! [`Error::AllServersFailed`].

use std::fmt;

use crate::reply::Rejection;

/// A query that got no usable response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// No server is configured (`ErrNoServers`).
    NoServers,
    /// The query could not be built, e.g. an invalid name.
    Query(String),
    /// Every server failed; carries the first failure
    /// (`ErrAllServersFailed` joined with it).
    AllServersFailed(Box<Error>),
    /// The reply was shorter than the DNS header (`ErrResponseTooShort`).
    ResponseTooShort(usize),
    /// The reply carried another transaction ID (`ErrIDMismatch`).
    IdMismatch {
        /// The ID of the reply.
        response: u16,
        /// The ID of the query.
        query: u16,
    },
    /// The reply had the TC flag set (`ErrTruncated`). Records may be
    /// missing from it, so the next server is tried. Carries the server.
    Truncated(String),
    /// The caller's deadline passed (`ErrDoT` with
    /// `context.DeadlineExceeded`).
    Timeout(String),
    /// Dial, TLS handshake or authentication, or framing failed
    /// (`ErrDoT`).
    Transport(String),
    /// The reply did not parse (`ErrResolverResponse`).
    BadResponse(String),
}

impl Error {
    /// Whether this error, or the first failure it carries, satisfies
    /// `pred`.
    fn any(&self, pred: &dyn Fn(&Error) -> bool) -> bool {
        match self {
            Self::AllServersFailed(first) => pred(self) || first.any(pred),
            _ => pred(self),
        }
    }

    /// The caller's deadline passed.
    pub fn is_timeout(&self) -> bool {
        self.any(&|e| matches!(e, Self::Timeout(_)))
    }

    /// Every server failed.
    pub fn is_all_servers_failed(&self) -> bool {
        matches!(self, Self::AllServersFailed(_))
    }

    /// A failure of the transport (dnsdata-go `ErrDoT`): dial, TLS,
    /// framing, a deadline, or a reply that is not one to the query or is
    /// truncated.
    pub fn is_transport(&self) -> bool {
        self.any(&|e| {
            matches!(
                e,
                Self::Transport(_)
                    | Self::Timeout(_)
                    | Self::ResponseTooShort(_)
                    | Self::IdMismatch { .. }
                    | Self::Truncated(_)
            )
        })
    }

    /// A reply with the TC flag set was received.
    pub fn is_truncated(&self) -> bool {
        self.any(&|e| matches!(e, Self::Truncated(_)))
    }

    /// A reply with another transaction ID was received.
    pub fn is_id_mismatch(&self) -> bool {
        self.any(&|e| matches!(e, Self::IdMismatch { .. }))
    }

    /// A reply shorter than the header was received.
    pub fn is_response_too_short(&self) -> bool {
        self.any(&|e| matches!(e, Self::ResponseTooShort(_)))
    }
}

impl From<Rejection> for Error {
    fn from(r: Rejection) -> Self {
        match r {
            Rejection::TooShort(n) => Self::ResponseTooShort(n),
            Rejection::IdMismatch { response, query } => Self::IdMismatch { response, query },
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoServers => write!(f, "dot: no servers configured"),
            Self::Query(m) => write!(f, "dot: build query: {m}"),
            Self::AllServersFailed(first) => write!(f, "dot: all servers failed: {first}"),
            Self::ResponseTooShort(n) => {
                write!(f, "dot resolver error: dot: response too short: {n} octets")
            }
            Self::IdMismatch { response, query } => write!(
                f,
                "dot resolver error: dot: response transaction ID mismatch: response 0x{response:04x}, query 0x{query:04x}"
            ),
            Self::Truncated(addr) => {
                write!(f, "dot resolver error: dot: response truncated: {addr}")
            }
            Self::Timeout(m) => write!(f, "dot resolver error: {m}: deadline exceeded"),
            Self::Transport(m) => write!(f, "dot resolver error: {m}"),
            Self::BadResponse(m) => write!(f, "dot: bad response: {m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for dnsdata::resolver::Error {
    fn from(e: Error) -> Self {
        if e.is_timeout() {
            Self::Timeout(e.to_string())
        } else {
            Self::Transport(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_through_all_servers_failed() {
        let e = Error::AllServersFailed(Box::new(Error::IdMismatch {
            response: 1,
            query: 2,
        }));
        assert!(e.is_all_servers_failed());
        assert!(e.is_id_mismatch());
        assert!(e.is_transport());
        assert!(!e.is_timeout());
        assert!(!Error::NoServers.is_transport());
    }

    #[test]
    fn maps_to_the_resolver_error() {
        let t = Error::AllServersFailed(Box::new(Error::Timeout("dial x".into())));
        assert!(dnsdata::resolver::Error::from(t).is_timeout());
        assert!(!dnsdata::resolver::Error::from(Error::NoServers).is_timeout());
    }
}
