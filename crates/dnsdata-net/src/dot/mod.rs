//! DNS over TLS (RFC 7858). Mirrors dnsdata-go `resolver/dot`.
//!
//! Each query opens a TLS connection to a configured server, sends the
//! query with the two-octet length framing of DNS over TCP (RFC 7858
//! §3.3), and reads one response. The server is authenticated as in the
//! strict privacy profile of RFC 8310: its certificate must chain to a
//! trusted root (the operating system's, or those given to
//! [`ClientBuilder::root_certificates`]) and match the server's name or
//! address, over TLS 1.2 or later. Connections are not reused.
//!
//! ```no_run
//! # async fn demo() -> Result<(), dnsdata_net::dot::Error> {
//! use dnsdata_net::dot::Client;
//! let c = Client::builder().servers(["1.1.1.1"]).build();
//! let resp = c.resolve("example.com.", dnsdata::types::TYPE_A, None).await?;
//! # let _ = resp; Ok(()) }
//! ```

mod error;

use std::time::{Duration, Instant};

use dnsdata::resolver::Response;
use dnsdata::resolver::message::{is_truncated, to_response};
use dnsdata::verifier::{QueryFuture, Resolver};
use dnsdata::wire::{QueryOptions, build_query_with_options};

pub use error::Error;

use crate::addr::{split_host_port, with_default_port};
use crate::deadline::{attempt_end, expired, run_until};
use crate::dial;
use crate::reply::{check, random_query_id};
use crate::stream;
use crate::tls::Connector;

/// The DNS-over-TLS port (RFC 7858 §3.1).
pub const DEFAULT_PORT: &str = "853";

/// How long one server attempt (dial, handshake, query and response)
/// waits by default. The whole query is bounded by the caller's deadline.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// A client for DNS over TLS. Build it with [`Client::builder`]. Nothing
/// changes after construction, so it may be shared; cloning it is cheap.
#[derive(Debug, Clone)]
pub struct Client {
    servers: Vec<String>,
    timeout: Duration,
    server_name: Option<String>,
    query_opts: QueryOptions,
    /// The TLS client, or why it could not be made (reported per query).
    connector: Result<Connector, String>,
}

/// Configures a [`Client`] (dnsdata-go's `With*` options).
#[derive(Debug, Clone, Default)]
pub struct ClientBuilder {
    servers: Vec<String>,
    timeout: Option<Duration>,
    server_name: Option<String>,
    roots: Option<Vec<Vec<u8>>>,
    query_opts: QueryOptions,
}

impl ClientBuilder {
    /// The servers to try in order, each `host:port`, or a host alone
    /// for port 853 (see [`normalize_addr`]). The host is the name the
    /// certificate must match unless [`ClientBuilder::server_name`] says
    /// otherwise. Without servers, queries fail with
    /// [`Error::NoServers`].
    pub fn servers<I, S>(mut self, addrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.servers = addrs
            .into_iter()
            .map(|a| normalize_addr(a.as_ref()))
            .collect();
        self
    }

    /// How long one server attempt waits (default [`DEFAULT_TIMEOUT`]).
    pub fn timeout(mut self, d: Duration) -> Self {
        self.timeout = Some(d);
        self
    }

    /// Trusts these DER-encoded certificates instead of the operating
    /// system's trust store, e.g. a private CA (dnsdata-go
    /// `tls.Config.RootCAs`).
    pub fn root_certificates<I, D>(mut self, ders: I) -> Self
    where
        I: IntoIterator<Item = D>,
        D: Into<Vec<u8>>,
    {
        self.roots = Some(ders.into_iter().map(Into::into).collect());
        self
    }

    /// The name every server's certificate must match, when it names the
    /// server rather than the address dialed (dnsdata-go
    /// `tls.Config.ServerName`).
    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    /// Sets the CD bit on every query (RFC 4035 §3.2.2), so a validating
    /// server returns data it would reject as bogus instead of SERVFAIL.
    /// Off by default.
    pub fn checking_disabled(mut self, cd: bool) -> Self {
        self.query_opts.checking_disabled = cd;
        self
    }

    /// The client. The trust store is read here; when it cannot be, the
    /// client reports why on every query.
    pub fn build(self) -> Client {
        Client {
            servers: self.servers,
            timeout: self.timeout.unwrap_or(DEFAULT_TIMEOUT),
            server_name: self.server_name,
            query_opts: self.query_opts,
            connector: Connector::new(self.roots.as_deref(), &[]),
        }
    }
}

impl Client {
    /// A builder with the defaults and no servers.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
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
    /// raw reply. Servers are tried in order; when all fail, the error is
    /// [`Error::AllServersFailed`] with the first failure. A reply with
    /// the TC flag set is a failure ([`Error::Truncated`]).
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
        let first = first.unwrap_or_else(|| Error::Transport("no server answered".to_owned()));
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
    /// records with the AD bit and RCODE. A non-zero RCODE is data, not
    /// an error; a reply that does not parse is [`Error::BadResponse`].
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
    /// `deadline`.
    pub fn resolver(&self, deadline: Option<Instant>) -> DotResolver {
        DotResolver {
            client: self.clone(),
            deadline,
        }
    }

    /// One TLS exchange with one server.
    async fn query_one(
        &self,
        addr: &str,
        id: u16,
        query: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, Error> {
        let connector = self
            .connector
            .as_ref()
            .map_err(|e| Error::Transport(format!("{addr}: {e}")))?;
        let name = self.server_name_for(addr);
        let exchange = async {
            let tcp = dial::connect_addr(addr)
                .await
                .map_err(|e| format!("dial {addr}: {e}"))?;
            let mut tls = connector
                .connect(tcp, name)
                .await
                .map_err(|e| format!("dial {addr}: {e}"))?;
            stream::exchange(&mut tls, query)
                .await
                .map_err(|e| format!("{addr}: {e}"))
        };
        let resp = match run_until(attempt_end(self.timeout, deadline), exchange).await {
            None if expired(deadline) => return Err(Error::Timeout(addr.to_owned())),
            None => return Err(Error::Transport(format!("{addr}: timed out"))),
            Some(r) => r.map_err(Error::Transport)?,
        };
        check(&resp, id)?;
        if is_truncated(&resp) {
            return Err(Error::Truncated(addr.to_owned()));
        }
        Ok(resp)
    }

    /// The name the certificate of `addr` must match: the configured
    /// one, else the host of `addr`, without a trailing dot (certificates
    /// name hosts without it).
    fn server_name_for<'a>(&'a self, addr: &'a str) -> &'a str {
        let name = self
            .server_name
            .as_deref()
            .or_else(|| split_host_port(addr).map(|(host, _)| host))
            .unwrap_or(addr);
        name.strip_suffix('.').unwrap_or(name)
    }
}

/// `addr` with port 853 when it has none. An IPv6 address with a port
/// must be in brackets (`[::1]:853`); a bare IPv6 address is bracketed.
pub fn normalize_addr(addr: &str) -> String {
    with_default_port(addr, DEFAULT_PORT)
}

/// A [`Client`] as the verifier's [`Resolver`], with the deadline of one
/// validation. Made by [`Client::resolver`].
#[derive(Debug, Clone)]
pub struct DotResolver {
    client: Client,
    deadline: Option<Instant>,
}

impl Resolver for DotResolver {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        Box::pin(async move {
            self.client
                .resolve(name, qtype, self.deadline)
                .await
                .map_err(Into::into)
        })
    }
}
