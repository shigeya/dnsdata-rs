//! The errors of the DoH client. Each variant stands for one of
//! dnsdata-go's sentinels in `resolver/doh`; the `is_*` methods answer
//! what `errors.Is` answers there, looking through
//! [`Error::AllProvidersFailed`].

use std::fmt;

/// A query that got no usable response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// No provider is configured (`ErrNoProviders`).
    NoProviders,
    /// The query could not be built, e.g. an invalid name.
    Query(String),
    /// Every provider failed; carries the first failure
    /// (`ErrAllProvidersFailed` joined with it).
    AllProvidersFailed(Box<Error>),
    /// A provider answered with a status outside 2xx
    /// (`ErrUnexpectedStatus`).
    UnexpectedStatus {
        /// The provider.
        url: String,
        /// The HTTP status.
        status: u16,
    },
    /// A provider answered with another Content-Type than
    /// `application/dns-message` (`ErrUnexpectedContentType`).
    UnexpectedContentType {
        /// The provider.
        url: String,
        /// The Content-Type received (empty when there was none).
        content_type: String,
    },
    /// A provider answered with a DNS message that has the TC flag set
    /// (`ErrTruncated`; RFC 8484 §10 allows it). Records may be missing
    /// from it, so the next provider is tried. Carries the provider.
    Truncated(String),
    /// The caller's deadline passed (`ErrDoH` with
    /// `context.DeadlineExceeded`).
    Timeout(String),
    /// The URL, dial, TLS, or HTTP exchange failed (`ErrDoH`).
    Transport(String),
    /// The reply did not parse (`ErrResolverResponse`).
    BadResponse(String),
}

impl Error {
    /// Whether this error, or the first failure it carries, satisfies
    /// `pred`.
    fn any(&self, pred: &dyn Fn(&Error) -> bool) -> bool {
        match self {
            Self::AllProvidersFailed(first) => pred(self) || first.any(pred),
            _ => pred(self),
        }
    }

    /// The caller's deadline passed.
    pub fn is_timeout(&self) -> bool {
        self.any(&|e| matches!(e, Self::Timeout(_)))
    }

    /// Every provider failed.
    pub fn is_all_providers_failed(&self) -> bool {
        matches!(self, Self::AllProvidersFailed(_))
    }

    /// A failure of the transport (dnsdata-go `ErrDoH`): URL, dial, TLS,
    /// HTTP framing, or a deadline.
    pub fn is_transport(&self) -> bool {
        self.any(&|e| matches!(e, Self::Transport(_) | Self::Timeout(_)))
    }

    /// A provider answered with a status outside 2xx.
    pub fn is_unexpected_status(&self) -> bool {
        self.any(&|e| matches!(e, Self::UnexpectedStatus { .. }))
    }

    /// A provider answered with another Content-Type.
    pub fn is_unexpected_content_type(&self) -> bool {
        self.any(&|e| matches!(e, Self::UnexpectedContentType { .. }))
    }

    /// A provider answered with a truncated DNS message.
    pub fn is_truncated(&self) -> bool {
        self.any(&|e| matches!(e, Self::Truncated(_)))
    }

    /// The reply did not parse.
    pub fn is_bad_response(&self) -> bool {
        matches!(self, Self::BadResponse(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoProviders => write!(f, "doh: no providers configured"),
            Self::Query(m) => write!(f, "doh: build query: {m}"),
            Self::AllProvidersFailed(first) => write!(f, "doh: all providers failed: {first}"),
            Self::UnexpectedStatus { url, status } => write!(
                f,
                "doh: unexpected http status: {url} returned HTTP {status}"
            ),
            Self::UnexpectedContentType { url, content_type } => write!(
                f,
                "doh: unexpected content type: {url} returned {content_type:?}"
            ),
            Self::Truncated(url) => write!(f, "doh: response truncated: {url}"),
            Self::Timeout(m) => write!(f, "doh error: {m}: deadline exceeded"),
            Self::Transport(m) => write!(f, "doh error: {m}"),
            Self::BadResponse(m) => write!(f, "doh: bad response: {m}"),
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
    fn looks_through_all_providers_failed() {
        let e = Error::AllProvidersFailed(Box::new(Error::UnexpectedStatus {
            url: "https://x/".into(),
            status: 500,
        }));
        assert!(e.is_all_providers_failed());
        assert!(e.is_unexpected_status());
        assert!(!e.is_transport());
        assert!(!e.is_timeout());
        let t = Error::AllProvidersFailed(Box::new(Error::Timeout("post x".into())));
        assert!(t.is_timeout() && t.is_transport());
        assert!(!Error::NoProviders.is_transport());
    }

    #[test]
    fn maps_to_the_resolver_error() {
        let t = Error::AllProvidersFailed(Box::new(Error::Timeout("post x".into())));
        assert!(dnsdata::resolver::Error::from(t).is_timeout());
        assert!(!dnsdata::resolver::Error::from(Error::NoProviders).is_timeout());
    }
}
