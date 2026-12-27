//! The errors of the auth client. Each variant stands for one of
//! dnsdata-go's sentinels; the `is_*` methods answer what `errors.Is`
//! answers there, looking through [`Error::AllServersFailed`] and the
//! stray datagrams a UDP failure carries.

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
    /// The UDP reply had the TC flag; the query is retried over TCP
    /// (`ErrUDPTruncated`).
    Truncated,
    /// The reply over TCP had the TC flag as well (`ErrTruncated`).
    /// Records may be missing from it, so the next server is tried.
    /// Carries the server.
    TruncatedOverTcp(String),
    /// The reply was shorter than the DNS header (`ErrResponseTooShort`).
    ResponseTooShort(usize),
    /// The reply carried another transaction ID (`ErrIDMismatch`).
    IdMismatch {
        /// The ID of the reply.
        response: u16,
        /// The ID of the query.
        query: u16,
    },
    /// The caller's deadline passed (`ErrAuth` with
    /// `context.DeadlineExceeded`).
    Timeout(String),
    /// Any other transport failure (`ErrAuth`). `stray` holds the last
    /// rejected datagram of each kind seen while waiting for a UDP reply.
    Transport {
        /// What failed.
        message: String,
        /// Rejected datagrams: [`Error::IdMismatch`] and
        /// [`Error::ResponseTooShort`], in that order.
        stray: Vec<Error>,
    },
    /// The reply did not parse (`ErrResolverResponse`).
    BadResponse(String),
}

impl Error {
    /// A transport failure with no stray datagrams.
    pub(crate) fn transport(message: impl Into<String>) -> Self {
        Self::Transport {
            message: message.into(),
            stray: Vec::new(),
        }
    }

    /// Whether this error, or one it carries, satisfies `pred`.
    fn any(&self, pred: &dyn Fn(&Error) -> bool) -> bool {
        if pred(self) {
            return true;
        }
        match self {
            Self::AllServersFailed(first) => first.any(pred),
            Self::Transport { stray, .. } => stray.iter().any(|e| e.any(pred)),
            _ => false,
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

    /// A server's reply was truncated over TCP too.
    pub fn is_truncated(&self) -> bool {
        self.any(&|e| matches!(e, Self::TruncatedOverTcp(_)))
    }

    /// A reply with another transaction ID was seen.
    pub fn is_id_mismatch(&self) -> bool {
        self.any(&|e| matches!(e, Self::IdMismatch { .. }))
    }

    /// A reply shorter than the header was seen.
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
            Self::NoServers => write!(f, "auth: no servers configured"),
            Self::Query(m) => write!(f, "auth: build query: {m}"),
            Self::AllServersFailed(first) => write!(f, "auth: all servers failed: {first}"),
            Self::Truncated => write!(f, "auth: udp response truncated, retry on tcp"),
            Self::TruncatedOverTcp(addr) => write!(
                f,
                "auth resolver error: auth: response truncated: tcp {addr}"
            ),
            Self::ResponseTooShort(n) => write!(f, "auth: response too short: {n} bytes"),
            Self::IdMismatch { response, query } => write!(
                f,
                "auth: response transaction ID mismatch: response ID 0x{response:04x}, query 0x{query:04x}"
            ),
            Self::Timeout(m) => write!(f, "auth resolver error: {m}: deadline exceeded"),
            Self::Transport { message, stray } => {
                write!(f, "auth resolver error: {message}")?;
                stray.iter().try_for_each(|e| write!(f, "; {e}"))
            }
            Self::BadResponse(m) => write!(f, "auth: bad response: {m}"),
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
    fn looks_through_all_servers_failed_and_stray() {
        let e = Error::AllServersFailed(Box::new(Error::Transport {
            message: "udp 127.0.0.1:53: no reply after 2 attempts".into(),
            stray: vec![
                Error::IdMismatch {
                    response: 1,
                    query: 2,
                },
                Error::ResponseTooShort(1),
            ],
        }));
        assert!(e.is_all_servers_failed());
        assert!(e.is_id_mismatch());
        assert!(e.is_response_too_short());
        assert!(!e.is_timeout());
    }

    #[test]
    fn maps_to_the_resolver_error() {
        let t = Error::AllServersFailed(Box::new(Error::Timeout("udp x".into())));
        assert!(dnsdata::resolver::Error::from(t).is_timeout());
        let n = dnsdata::resolver::Error::from(Error::NoServers);
        assert!(!n.is_timeout());
    }
}
