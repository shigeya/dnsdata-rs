//! The transport the chain walker fetches records through.

use std::future::Future;
use std::pin::Pin;

use crate::resolver::{Error, Response};

/// The future a [`Resolver`] query returns. It need not be `Send`: in a
/// browser the query is a `fetch` promise.
pub type QueryFuture<'a> = Pin<Box<dyn Future<Output = Result<Response, Error>> + 'a>>;

/// Fetches the records for a (name, type). Implementations do no
/// signature validation; the verifier does.
///
/// - `name` is fully qualified with a trailing dot, in lower case.
/// - The response carries every record of the answer and authority
///   sections, including the RRSIGs; the verifier filters by type.
/// - No records and RCODE 0 means the name exists without the RRset
///   (NODATA); for NXDOMAIN set RCODE 3 (or return no records).
/// - Other RCODEs are data in [`Response::rcode`], not errors.
/// - Network, parse and other transport failures are an [`Error`]; a
///   timeout or cancellation is [`Error::Timeout`].
///
/// To cancel a validation, drop its future; to bound it in time, give
/// the resolver a deadline and let it answer [`Error::Timeout`].
pub trait Resolver {
    /// Queries (`name`, `qtype`).
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a>;
}

/// Adapts a closure to [`Resolver`] (dnsdata-go `ResolverFunc`). The
/// closure gets the name as an owned string, so its future may outlive
/// the borrow.
pub struct ResolverFn<F>(pub F);

impl<F, Fut> Resolver for ResolverFn<F>
where
    F: Fn(String, u16) -> Fut,
    Fut: Future<Output = Result<Response, Error>> + 'static,
{
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        Box::pin((self.0)(name.to_string(), qtype))
    }
}
