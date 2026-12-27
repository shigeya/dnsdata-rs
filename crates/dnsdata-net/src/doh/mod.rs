//! DNS over HTTPS (RFC 8484). Mirrors dnsdata-go `resolver/doh`.
//!
//! Each query is one HTTP/1.1 POST of the DNS message
//! (`application/dns-message`) on a new connection, to the providers in
//! order until one answers 2xx with that media type. The response body
//! is the DNS reply, read up to 64 KiB. A non-zero RCODE is data, not a
//! failure: only transport failures, a status outside 2xx, another
//! Content-Type and a DNS message with the TC flag set (records may be
//! missing from it) move on to the next provider.
//!
//! `https` providers are authenticated as DoT servers are: the
//! certificate must chain to a trusted root (the operating system's, or
//! those given to [`ClientBuilder::root_certificates`]) and match the
//! URL's host. `http` URLs are accepted for tests and local relays.
//!
//! Unlike dnsdata-go, whose `net/http` client does both, redirects are
//! not followed (a 3xx is an unexpected status) and no proxy is used,
//! whatever the environment says.
//!
//! # Default providers
//!
//! Cloudflare, then Google, as in dnsdata-wasm's `dohResolver`.
//! dnsdata-go tries Quad9 third; it is left out here because this client
//! speaks HTTP/1.1 only and Quad9's endpoint answers HTTP/1.1 with 505
//! (HTTP Version Not Supported), so it could never answer.
//! [`DEFAULT_QUAD9`] stays for callers whose own list reaches it through
//! an HTTP/1.1 relay. Each provider gets [`DEFAULT_TIMEOUT`]
//! (10 s, dnsdata-go's HTTP client timeout) before the next is tried;
//! the whole query is bounded by the caller's deadline.
//!
//! ```no_run
//! # async fn demo() -> Result<(), dnsdata_net::doh::Error> {
//! use dnsdata_net::doh::Client;
//! let c = Client::builder().build();
//! let resp = c.resolve("example.com.", dnsdata::types::TYPE_A, None).await?;
//! # let _ = resp; Ok(()) }
//! ```

mod error;

use std::time::{Duration, Instant};

use dnsdata::resolver::Response;
use dnsdata::resolver::message::{is_truncated, to_response};
use dnsdata::verifier::{QueryFuture, Resolver};
use dnsdata::wire::{QueryOptions, build_query_with_options};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

pub use error::Error;

use crate::deadline::{attempt_end, expired, run_until};
use crate::dial;
use crate::http::{self, Url};
use crate::reply::random_query_id;
use crate::tls::Connector;

/// Cloudflare's endpoint.
pub const DEFAULT_CLOUDFLARE: &str = "https://cloudflare-dns.com/dns-query";
/// Google's endpoint.
pub const DEFAULT_GOOGLE: &str = "https://dns.google/dns-query";
/// Quad9's endpoint. Not among the defaults: it answers HTTP/1.1 with 505.
pub const DEFAULT_QUAD9: &str = "https://dns.quad9.net/dns-query";

/// The media type of DoH messages (RFC 8484 §6).
pub const MEDIA_TYPE: &str = "application/dns-message";

/// How long one provider attempt (dial, handshake, request and response)
/// waits by default.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// The `User-Agent` sent by default.
pub const DEFAULT_USER_AGENT: &str = "dnsdata-rs/doh";

/// The most octets of a response body that are read (dnsdata-go caps it
/// at 64 KiB too; a DNS message is at most 65,535).
const MAX_RESPONSE: usize = 64 * 1024;

/// The ALPN protocol offered to `https` providers: HTTP/1.1 only, since
/// that is all this client speaks.
const ALPN_HTTP11: &[u8] = b"http/1.1";

/// The default providers in the order they are tried: Cloudflare, then
/// Google (dnsdata-go's `DefaultProviders` without Quad9; see the module
/// documentation).
pub fn default_providers() -> Vec<String> {
    [DEFAULT_CLOUDFLARE, DEFAULT_GOOGLE]
        .map(str::to_owned)
        .to_vec()
}

/// A DoH client with provider failover. Build it with [`Client::builder`].
/// Nothing changes after construction, so it may be shared; cloning it is
/// cheap.
#[derive(Debug, Clone)]
pub struct Client {
    providers: Vec<String>,
    timeout: Duration,
    user_agent: String,
    query_opts: QueryOptions,
    /// The TLS client, or why it could not be made (reported per query
    /// to an `https` provider).
    connector: Result<Connector, String>,
}

/// Configures a [`Client`] (dnsdata-go's `With*` options).
#[derive(Debug, Clone, Default)]
pub struct ClientBuilder {
    providers: Vec<String>,
    timeout: Option<Duration>,
    user_agent: Option<String>,
    roots: Option<Vec<Vec<u8>>>,
    query_opts: QueryOptions,
}

impl ClientBuilder {
    /// The provider URLs to try in order. An empty list means the
    /// defaults ([`default_providers`]).
    pub fn providers<I, S>(mut self, urls: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.providers = urls.into_iter().map(|u| u.as_ref().to_owned()).collect();
        self
    }

    /// How long one provider attempt waits (default [`DEFAULT_TIMEOUT`]).
    pub fn timeout(mut self, d: Duration) -> Self {
        self.timeout = Some(d);
        self
    }

    /// The `User-Agent` header (default [`DEFAULT_USER_AGENT`]). Control
    /// characters are dropped.
    pub fn user_agent(mut self, ua: impl AsRef<str>) -> Self {
        self.user_agent = Some(ua.as_ref().chars().filter(|c| !c.is_control()).collect());
        self
    }

    /// Trusts these DER-encoded certificates instead of the operating
    /// system's trust store, e.g. a private CA.
    pub fn root_certificates<I, D>(mut self, ders: I) -> Self
    where
        I: IntoIterator<Item = D>,
        D: Into<Vec<u8>>,
    {
        self.roots = Some(ders.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the CD bit on every query (RFC 4035 §3.2.2), so a validating
    /// provider returns data it would reject as bogus instead of
    /// SERVFAIL. Off by default.
    pub fn checking_disabled(mut self, cd: bool) -> Self {
        self.query_opts.checking_disabled = cd;
        self
    }

    /// The client. The trust store is read here; when it cannot be, the
    /// client reports why on every query to an `https` provider.
    pub fn build(self) -> Client {
        let providers = if self.providers.is_empty() {
            default_providers()
        } else {
            self.providers
        };
        Client {
            providers,
            timeout: self.timeout.unwrap_or(DEFAULT_TIMEOUT),
            user_agent: self
                .user_agent
                .unwrap_or_else(|| DEFAULT_USER_AGENT.to_owned()),
            query_opts: self.query_opts,
            connector: Connector::new(self.roots.as_deref(), &[ALPN_HTTP11]),
        }
    }
}

impl Client {
    /// A builder with the defaults.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }

    /// The configured providers.
    pub fn providers(&self) -> &[String] {
        &self.providers
    }

    /// The `User-Agent` sent.
    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }

    /// Queries (`qname`, `qtype`) with the DO bit and answers the raw
    /// reply from the first provider that gives one; parse it with
    /// [`dnsdata::wire::parse_message`].
    pub async fn query(
        &self,
        qname: &str,
        qtype: u16,
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, Error> {
        let id = random_query_id().map_err(|e| Error::Query(format!("random ID: {e}")))?;
        let msg = build_query_with_options(id, qname, qtype, self.query_opts)
            .map_err(|e| Error::Query(e.to_string()))?;
        self.query_raw(&msg, deadline).await
    }

    /// Sends a prebuilt query and answers the raw reply. Providers are
    /// tried in order; when all fail, the error is
    /// [`Error::AllProvidersFailed`] with the first failure. As in
    /// dnsdata-go, the reply is not matched to the query here.
    pub async fn query_raw(
        &self,
        query: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, Error> {
        if self.providers.is_empty() {
            return Err(Error::NoProviders);
        }
        let mut first = None;
        for url in &self.providers {
            if expired(deadline) {
                first.get_or_insert_with(|| Error::Timeout(format!("post {url}")));
                break;
            }
            match self.post_one(url, query, deadline).await {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        let first = first.unwrap_or_else(|| Error::Transport("no provider answered".to_owned()));
        // The deadline ended the query even when an earlier provider
        // failed otherwise first: report it, so the verifier sees a timeout.
        let first = if expired(deadline) && !first.is_timeout() {
            Error::Timeout(format!("after the first failure ({first})"))
        } else {
            first
        };
        Err(Error::AllProvidersFailed(Box::new(first)))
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
    pub fn resolver(&self, deadline: Option<Instant>) -> DohResolver {
        DohResolver {
            client: self.clone(),
            deadline,
        }
    }

    /// One POST to one provider, bounded by the per-provider timeout and
    /// the deadline.
    async fn post_one(
        &self,
        url: &str,
        query: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, Error> {
        let target =
            http::parse_url(url).map_err(|e| Error::Transport(format!("build request: {e}")))?;
        let exchange = async {
            let tcp = dial::connect(&target.host, target.port)
                .await
                .map_err(|e| Error::Transport(format!("post {url}: dial: {e}")))?;
            if !target.tls {
                return self.post_over(tcp, url, &target, query).await;
            }
            let connector = self
                .connector
                .as_ref()
                .map_err(|e| Error::Transport(format!("post {url}: {e}")))?;
            let tls = connector
                .connect(tcp, &target.host)
                .await
                .map_err(|e| Error::Transport(format!("post {url}: {e}")))?;
            self.post_over(tls, url, &target, query).await
        };
        match run_until(attempt_end(self.timeout, deadline), exchange).await {
            None if expired(deadline) => Err(Error::Timeout(format!("post {url}"))),
            None => Err(Error::Transport(format!("post {url}: timed out"))),
            Some(r) => r,
        }
    }

    /// The request and response of one POST on an open connection.
    async fn post_over<S>(
        &self,
        mut s: S,
        url: &str,
        target: &Url,
        query: &[u8],
    ) -> Result<Vec<u8>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let transport = |e: String| Error::Transport(format!("post {url}: {e}"));
        let request = http::post_request(
            target,
            &[
                ("Content-Type", MEDIA_TYPE),
                ("Accept", MEDIA_TYPE),
                ("User-Agent", &self.user_agent),
            ],
            query,
        );
        s.write_all(&request)
            .await
            .map_err(|e| transport(format!("write: {e}")))?;
        s.flush()
            .await
            .map_err(|e| transport(format!("write: {e}")))?;
        let mut r = BufReader::new(s);
        let head = http::read_head(&mut r).await.map_err(transport)?;
        if !(200..300).contains(&head.status) {
            return Err(Error::UnexpectedStatus {
                url: url.to_owned(),
                status: head.status,
            });
        }
        // Parameters (`; charset=…`) may follow the media type.
        let content_type = head.header("content-type").unwrap_or("");
        if !content_type.starts_with(MEDIA_TYPE) {
            return Err(Error::UnexpectedContentType {
                url: url.to_owned(),
                content_type: content_type.to_owned(),
            });
        }
        let body = http::read_body(&mut r, &head, MAX_RESPONSE)
            .await
            .map_err(transport)?;
        if is_truncated(&body) {
            return Err(Error::Truncated(url.to_owned()));
        }
        Ok(body)
    }
}

/// A [`Client`] as the verifier's [`Resolver`], with the deadline of one
/// validation. Made by [`Client::resolver`].
#[derive(Debug, Clone)]
pub struct DohResolver {
    client: Client,
    deadline: Option<Instant>,
}

impl Resolver for DohResolver {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        Box::pin(async move {
            self.client
                .resolve(name, qtype, self.deadline)
                .await
                .map_err(Into::into)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// dnsdata-go `TestClient_QueryRaw_NoProviders`: the builder turns an
    /// empty list into the defaults, so only a client changed in place
    /// has none.
    #[tokio::test]
    async fn no_providers() {
        let mut c = Client::builder().build();
        c.providers.clear();
        let err = c.query_raw(&[0], None).await.expect_err("no providers");
        assert_eq!(err, Error::NoProviders);
    }

    /// dnsdata-go `TestClient_DefaultUserAgent`.
    #[test]
    fn the_user_agent() {
        assert_eq!(Client::builder().build().user_agent(), DEFAULT_USER_AGENT);
        let c = Client::builder().user_agent("test-ua/1.0\r\nX: y").build();
        assert_eq!(c.user_agent(), "test-ua/1.0X: y");
    }

    /// dnsdata-go `TestClient_WithProvidersEmptyNormalisesToDefaults` and
    /// `TestDefaultProviders_IsCopy`.
    #[test]
    fn empty_providers_are_the_defaults() {
        let c = Client::builder().providers(Vec::<String>::new()).build();
        assert_eq!(c.providers(), default_providers());
        assert_eq!(default_providers(), [DEFAULT_CLOUDFLARE, DEFAULT_GOOGLE]);
    }
}
