//! Plain DNS over UDP and TCP to servers the caller names
//! (authoritative servers, recursive resolvers, or a local stub).
//! Mirrors dnsdata-go `resolver/auth`.
//!
//! - Queries are built with [`dnsdata::wire::build_query_with_options`]
//!   (EDNS(0), the DO bit), the same octets as DoH.
//! - UDP is tried first. When no reply comes within the per-attempt
//!   timeout, the query is sent again on the same socket with the same
//!   transaction ID, up to [`DEFAULT_UDP_ATTEMPTS`] times in all; a late
//!   reply to an earlier transmission is accepted. Datagrams that are too
//!   short or carry another ID are skipped. The caller's deadline bounds
//!   the whole query, retransmissions and failover included.
//! - A reply with the TC flag is replayed once over TCP (RFC 1035
//!   §4.2.1), framed with a two-octet length (§4.2.2). A TCP reply with
//!   the flag is a failure of that server ([`Error::TruncatedOverTcp`]).
//! - The servers are tried in order; the first usable reply wins.
//!
//! Nothing is read from `/etc/resolv.conf`; the caller supplies the
//! servers and the deadline.
//!
//! ```no_run
//! # async fn demo() -> Result<(), dnsdata_net::auth::Error> {
//! use dnsdata_net::auth::Client;
//! let c = Client::builder().servers(["192.0.2.53"]).build();
//! let resp = c.resolve("example.com.", dnsdata::types::TYPE_A, None).await?;
//! # let _ = resp; Ok(()) }
//! ```

mod error;
mod udp;

use std::time::{Duration, Instant};

use dnsdata::resolver::Response;
use dnsdata::resolver::message::{is_truncated, to_response};
use dnsdata::verifier::{QueryFuture, Resolver};
use dnsdata::wire::{QueryOptions, build_query_with_options};

pub use error::Error;

use crate::addr::with_default_port;
use crate::deadline::{attempt_end, expired, run_until};
use crate::dial;
use crate::reply::{check, random_query_id};
use crate::stream;

/// The largest UDP reply accepted by default: the EDNS payload size the
/// query advertises.
pub const DEFAULT_UDP_BUFFER_SIZE: usize = 4096;

/// How long one transport attempt waits by default: one UDP transmission
/// and its reply, or one TCP exchange. The whole query is bounded by the
/// caller's deadline.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

/// How many times a query is sent over UDP to one server, by default,
/// before the client moves to the next server.
pub const DEFAULT_UDP_ATTEMPTS: u32 = 3;

/// RFC 1035's minimum DNS UDP message size; smaller buffers are raised.
const MIN_UDP_BUFFER_SIZE: usize = 512;

const DEFAULT_PORT: &str = "53";

/// A client for plain DNS over UDP / TCP. Build it with
/// [`Client::builder`]. Nothing changes after construction, so it may be
/// shared; cloning it is cheap enough to hand one to each verifier.
#[derive(Debug, Clone)]
pub struct Client {
    servers: Vec<String>,
    timeout: Duration,
    udp_attempts: u32,
    udp_buf_size: usize,
    query_opts: QueryOptions,
}

/// Configures a [`Client`] (dnsdata-go's `With*` options).
#[derive(Debug, Clone)]
pub struct ClientBuilder(Client);

impl ClientBuilder {
    /// The servers to try in order, each `ip:port`, or an address alone
    /// for port 53 (see [`normalize_addr`]). Without servers, queries
    /// fail with [`Error::NoServers`].
    pub fn servers<I, S>(mut self, addrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.0.servers = addrs
            .into_iter()
            .map(|a| normalize_addr(a.as_ref()))
            .collect();
        self
    }

    /// How long one transport attempt waits (default
    /// [`DEFAULT_TIMEOUT`]). Without a deadline one server can take
    /// attempts × timeout, plus one TCP attempt after a truncated reply.
    pub fn timeout(mut self, d: Duration) -> Self {
        self.0.timeout = d;
        self
    }

    /// How many times a query is sent over UDP to one server (default
    /// [`DEFAULT_UDP_ATTEMPTS`]). Values below 1 are raised to 1.
    pub fn udp_attempts(mut self, n: u32) -> Self {
        self.0.udp_attempts = n.max(1);
        self
    }

    /// The UDP receive buffer (default [`DEFAULT_UDP_BUFFER_SIZE`]).
    /// Values below 512 are raised to 512.
    pub fn udp_buffer_size(mut self, n: usize) -> Self {
        self.0.udp_buf_size = n.max(MIN_UDP_BUFFER_SIZE);
        self
    }

    /// Sets the CD bit on every query (RFC 4035 §3.2.2), so a validating
    /// server returns data it would reject as bogus instead of SERVFAIL.
    /// Off by default.
    pub fn checking_disabled(mut self, cd: bool) -> Self {
        self.0.query_opts.checking_disabled = cd;
        self
    }

    /// The client.
    pub fn build(self) -> Client {
        self.0
    }
}

impl Client {
    /// A builder with the defaults and no servers.
    pub fn builder() -> ClientBuilder {
        ClientBuilder(Client {
            servers: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
            udp_attempts: DEFAULT_UDP_ATTEMPTS,
            udp_buf_size: DEFAULT_UDP_BUFFER_SIZE,
            query_opts: QueryOptions::default(),
        })
    }

    /// The configured servers, normalised.
    pub fn servers(&self) -> &[String] {
        &self.servers
    }

    /// Queries (`qname`, `qtype`) and answers the raw reply from the first
    /// server that gives one; parse it with [`dnsdata::wire::parse_message`].
    pub async fn query(
        &self,
        qname: &str,
        qtype: u16,
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, Error> {
        let id = random_query_id().map_err(|e| Error::Query(format!("random ID: {e}")))?;
        let msg = build_query_with_options(id, qname, qtype, self.query_opts)
            .map_err(|e| Error::Query(e.to_string()))?;
        self.query_raw(id, &msg, deadline).await
    }

    /// Sends a prebuilt query whose transaction ID is `id` and answers the
    /// raw reply; a reply with another ID is not accepted. The reply
    /// never has the TC flag set: a truncated UDP reply is retried over
    /// TCP, and a server whose TCP reply is truncated too has failed.
    pub async fn query_raw(
        &self,
        id: u16,
        query: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, Error> {
        if self.servers.is_empty() {
            return Err(Error::NoServers);
        }
        let mut first = None;
        for addr in &self.servers {
            if expired(deadline) {
                first.get_or_insert_with(|| Error::Timeout(addr.clone()));
                break;
            }
            match self.query_one(addr, id, query, deadline).await {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        let first = first.unwrap_or_else(|| Error::transport("no server answered"));
        // The deadline ended the query even when an earlier server failed
        // otherwise first: report it, so the verifier sees a timeout.
        let first = if expired(deadline) && !first.is_timeout() {
            Error::Timeout(format!("after the first failure ({first})"))
        } else {
            first
        };
        Err(Error::AllServersFailed(Box::new(first)))
    }

    /// Queries (`name`, `qtype`) and answers the answer and authority
    /// records with the AD bit and RCODE. The authority section carries
    /// the NSEC / NSEC3 proofs a verifier needs (RFC 4035 §3.1.3). A
    /// non-zero RCODE is data, not an error; a reply that does not parse
    /// is [`Error::BadResponse`].
    pub async fn resolve(
        &self,
        name: &str,
        qtype: u16,
        deadline: Option<Instant>,
    ) -> Result<Response, Error> {
        let raw = self.query(name, qtype, deadline).await?;
        to_response(&raw).map_err(|e| Error::BadResponse(e.to_string()))
    }

    /// This client as the verifier's resolver, every query bounded by
    /// `deadline` (dnsdata-go `verifier.ResolverFunc(c.Resolve)` with a
    /// context deadline).
    pub fn resolver(&self, deadline: Option<Instant>) -> AuthResolver {
        AuthResolver {
            client: self.clone(),
            deadline,
        }
    }

    /// UDP, then TCP when the UDP reply is truncated, to one server.
    async fn query_one(
        &self,
        addr: &str,
        id: u16,
        query: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, Error> {
        match self.query_udp(addr, id, query, deadline).await {
            Err(Error::Truncated) => self.query_tcp(addr, id, query, deadline).await,
            r => r,
        }
    }

    /// One TCP exchange (TCP retransmits on its own).
    async fn query_tcp(
        &self,
        addr: &str,
        id: u16,
        query: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, Error> {
        let end = attempt_end(self.timeout, deadline);
        let exchange = async {
            let mut conn = dial::connect_addr(addr)
                .await
                .map_err(|e| Error::transport(format!("tcp dial {addr}: {e}")))?;
            stream::exchange(&mut conn, query)
                .await
                .map_err(|e| Error::transport(format!("tcp {addr}: {e}")))
        };
        let resp = match run_until(end, exchange).await {
            None if expired(deadline) => return Err(Error::Timeout(format!("tcp {addr}"))),
            None => return Err(Error::transport(format!("tcp {addr}: timed out"))),
            Some(r) => r?,
        };
        check(&resp, id)?;
        if is_truncated(&resp) {
            return Err(Error::TruncatedOverTcp(addr.to_owned()));
        }
        Ok(resp)
    }
}

/// `addr` with port 53 when it has none. An IPv6 address with a port
/// must be in brackets (`[::1]:53`); a bare IPv6 address is bracketed.
pub fn normalize_addr(addr: &str) -> String {
    with_default_port(addr, DEFAULT_PORT)
}

/// A [`Client`] as the verifier's [`Resolver`], with the deadline of one
/// validation. Made by [`Client::resolver`].
#[derive(Debug, Clone)]
pub struct AuthResolver {
    client: Client,
    deadline: Option<Instant>,
}

impl Resolver for AuthResolver {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        Box::pin(async move {
            self.client
                .resolve(name, qtype, self.deadline)
                .await
                .map_err(Into::into)
        })
    }
}
