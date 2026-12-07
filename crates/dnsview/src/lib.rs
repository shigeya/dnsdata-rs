//! dnsview validates DNS queries against one server with the
//! chain-of-trust verifier and prints each result as one line of JSON.
//! It is a diagnostic tool, and a port of dnsdata-go's `cmd/dnsview`:
//! the same flags, the same lines, the same exit status.
//!
//! ```text
//! dnsview -server ADDR [-type A,AAAA] [-anchors FILE] [-cd] [-opkey] [-cut-discovery label|signer] [-timeout 10s] NAME...
//! ```
//!
//! Each NAME is queried for each `-type`, in order, and produces one line:
//!
//! ```text
//! {"query":{"name":"…","type":"A"},"server":"…","error":"…","result":{…}}
//! ```
//!
//! "error" is present only when validation could not run to completion;
//! "result" is the verifier's result as it serialises itself (dnsdata-go
//! DESIGN.md MUST 10), or null when none was produced. Queries go to the
//! server over UDP, retried over TCP when the answer is truncated.
//! Without `-anchors` the built-in IANA root anchors are used.
//! `-cut-discovery` selects how the verifier finds the zone cuts: `label`
//! (the default, [`CutDiscovery::Label`]) or `signer`
//! ([`CutDiscovery::Signer`]).
//!
//! With `-opkey`, `-type` defaults to TLSA, and a line whose validated
//! answer is a TLSA RRset also carries the records read as OPKEY RDATA,
//! each marked usable or not with the reason (see [`OpkeyView`]).
//!
//! Exit status: 0 when every query produced a result without error (and,
//! under `-opkey`, every OPKEY view decoded), 1 when at least one did
//! not, 2 on a usage error.
//!
//! `-transport` chooses how the queries reach the server: `udp` (the
//! default: plain DNS, UDP then TCP on truncation; `-server` is `ip` or
//! `ip:port`, port 53), `dot` (DNS over TLS; `-server` is `host` or
//! `host:port`, port 853, and the certificate must match the host) or
//! `doh` (DNS over HTTPS; `-server` is an `https://` URL). The line's
//! "server" is the server as normalised for its transport. dnsdata-go's
//! dnsview has no `-transport` yet; without it the two take the same
//! arguments and print the same lines.
//!
//! The transport is the one seam: [`Env::new_resolver`] makes the
//! resolver for each validation. [`net_resolver`] makes the one
//! `-transport` names; tests put a resolver of their own there.
#![cfg(not(target_arch = "wasm32"))]

mod args;
mod opkey;

use std::io::{self, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dnsdata::dnssec::RootAnchors;
use dnsdata::verifier::{CutDiscovery, QueryFuture, Resolver, ValidationResult, Verifier};
use dnsdata_net::{auth, doh, dot};
use serde::Serialize;

pub use args::{
    DEFAULT_TIMEOUT, Parsed, cross_queries, load_anchors, parse_args, parse_duration, parse_types,
    type_name,
};
pub use opkey::{OpkeyRecord, OpkeyView, carries_opkey, read_opkey};

/// Every query produced a result without error.
pub const EXIT_OK: u8 = 0;
/// At least one query did not.
pub const EXIT_QUERY_ERROR: u8 = 1;
/// The command line was not usable.
pub const EXIT_USAGE: u8 = 2;

/// What the command line configured.
#[derive(Debug, Clone)]
pub struct Config {
    /// How the queries reach the server.
    pub transport: Transport,
    /// The server, normalised for the transport: `ip:port` (udp),
    /// `host:port` (dot) or the URL as given (doh).
    pub server: String,
    /// The root trust anchors.
    pub anchors: RootAnchors,
    /// Set the CD bit on queries.
    pub cd: bool,
    /// Read TLSA answers as OPKEY RDATA.
    pub opkey: bool,
    /// How the verifier finds the zone cuts.
    pub cut_discovery: CutDiscovery,
    /// The time limit of each query's validation.
    pub timeout: Duration,
    /// Each NAME with each type, in output order.
    pub queries: Vec<Query>,
}

/// How the queries reach the server (`-transport`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Transport {
    /// Plain DNS: UDP, then TCP when the answer is truncated.
    #[default]
    Udp,
    /// DNS over TLS (RFC 7858).
    Dot,
    /// DNS over HTTPS (RFC 8484).
    Doh,
}

impl Transport {
    /// The transport a `-transport` value names: `udp`, `dot` or `doh`.
    pub fn from_flag(s: &str) -> Option<Self> {
        match s {
            "udp" => Some(Self::Udp),
            "dot" => Some(Self::Dot),
            "doh" => Some(Self::Doh),
            _ => None,
        }
    }
}

/// One (name, type) to validate, and the "query" member of its line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Query {
    /// The name as given on the command line.
    pub name: String,
    /// The type's mnemonic, or `TYPE<n>`.
    #[serde(rename = "type")]
    pub type_name: String,
    /// The type code.
    #[serde(skip)]
    pub qtype: u16,
}

/// The source of "now" in Unix seconds.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Makes the resolver of one validation, bounded by its deadline.
pub type ResolverFactory = Box<dyn Fn(&Config, Option<Instant>) -> Box<dyn Resolver>>;

/// What [`run`] needs from the outside, so tests can swap the transport
/// and the clock.
pub struct Env<'a> {
    /// Where the lines go.
    pub stdout: &'a mut dyn Write,
    /// Where usage and errors go.
    pub stderr: &'a mut dyn Write,
    /// The verifier's clock.
    pub now: Clock,
    /// The transport.
    pub new_resolver: ResolverFactory,
}

/// Plain DNS to `cfg.server`: UDP with the client's default
/// retransmissions, then TCP on truncation. `deadline` bounds the whole
/// validation, not each attempt.
pub fn auth_resolver(cfg: &Config, deadline: Option<Instant>) -> Box<dyn Resolver> {
    let client = auth::Client::builder()
        .servers([cfg.server.as_str()])
        .checking_disabled(cfg.cd)
        .build();
    Box::new(client.resolver(deadline))
}

/// The resolver of `cfg.transport` to `cfg.server`, with the CD bit as
/// configured. `deadline` bounds the whole validation.
pub fn net_resolver(cfg: &Config, deadline: Option<Instant>) -> Box<dyn Resolver> {
    match cfg.transport {
        Transport::Udp => auth_resolver(cfg, deadline),
        Transport::Dot => {
            let client = dot::Client::builder()
                .servers([cfg.server.as_str()])
                .checking_disabled(cfg.cd)
                .build();
            Box::new(client.resolver(deadline))
        }
        Transport::Doh => {
            let client = doh::Client::builder()
                .providers([cfg.server.as_str()])
                .checking_disabled(cfg.cd)
                .build();
            Box::new(client.resolver(deadline))
        }
    }
}

/// One output line.
#[derive(Debug, Serialize)]
struct Line {
    query: Query,
    server: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
    result: Option<ValidationResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    opkey: Option<OpkeyView>,
}

impl Line {
    /// Whether the line counts against the exit status.
    fn failed(&self) -> bool {
        !self.error.is_empty() || self.opkey.as_ref().is_some_and(|o| !o.error.is_empty())
    }
}

/// Runs dnsview on `args` (without the program name) and answers the
/// exit status.
pub async fn run(args: &[String], env: Env<'_>) -> u8 {
    let Env {
        stdout,
        stderr,
        now,
        new_resolver,
    } = env;
    let cfg = match parse_args(args, stderr) {
        Parsed::Run(cfg) => cfg,
        Parsed::Help => return EXIT_OK,
        Parsed::Usage => return EXIT_USAGE,
    };
    let mut status = EXIT_OK;
    for q in &cfg.queries {
        let line = match validate(&cfg, q, &now, &new_resolver).await {
            Ok(line) => line,
            Err(e) => {
                let _ = writeln!(stderr, "dnsview: {e}");
                return EXIT_USAGE;
            }
        };
        if line.failed() {
            status = EXIT_QUERY_ERROR;
        }
        if let Err(e) = write_line(stdout, &line) {
            let _ = writeln!(stderr, "dnsview: {e}");
            return EXIT_QUERY_ERROR;
        }
    }
    status
}

/// Validates one query with a verifier of its own, whose resolver is
/// bounded by the query's deadline.
async fn validate(
    cfg: &Config,
    q: &Query,
    now: &Clock,
    new_resolver: &ResolverFactory,
) -> Result<Line, dnsdata::verifier::Error> {
    let deadline = Instant::now().checked_add(cfg.timeout);
    let clock = Arc::clone(now);
    let verifier = Verifier::builder()
        .resolver(Boxed(new_resolver(cfg, deadline)))
        .trust_anchors(cfg.anchors.clone())
        .clock(move || clock())
        .cut_discovery(cfg.cut_discovery)
        .build()?;
    let (result, error) = match verifier.validate(&q.name, q.qtype).await {
        Ok(res) => (Some(res), String::new()),
        Err(e) => (e.result.map(|r| *r), e.error.to_string()),
    };
    let opkey = if cfg.opkey {
        read_opkey(result.as_ref())
    } else {
        None
    };
    Ok(Line {
        query: q.clone(),
        server: cfg.server.clone(),
        error,
        result,
        opkey,
    })
}

/// Writes `line` as Go's `json.Encoder` with `SetEscapeHTML(false)`
/// does: `<`, `>`, `&` as they are, U+2028 and U+2029 escaped.
fn write_line(out: &mut dyn Write, line: &Line) -> io::Result<()> {
    let json = serde_json::to_string(line).map_err(io::Error::other)?;
    let json = json
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    writeln!(out, "{json}")
}

/// A boxed resolver as a resolver.
struct Boxed(Box<dyn Resolver>);

impl Resolver for Boxed {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        self.0.query(name, qtype)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(error: &str, opkey: Option<OpkeyView>) -> Line {
        Line {
            query: Query {
                name: "_k._op.example.test.".to_string(),
                type_name: "TLSA".to_string(),
                qtype: dnsdata::types::TYPE_TLSA,
            },
            server: "192.0.2.53:53".to_string(),
            error: error.to_string(),
            result: None,
            opkey,
        }
    }

    fn view(error: &str) -> OpkeyView {
        OpkeyView {
            records: Vec::new(),
            error: error.to_string(),
        }
    }

    #[test]
    fn a_line_fails_on_an_error_or_an_unreadable_opkey_rrset() {
        assert!(!line("", None).failed());
        assert!(!line("", Some(view(""))).failed());
        assert!(line("resolver: unreachable", None).failed());
        assert!(line("", Some(view("record 0: too short"))).failed());
    }

    #[test]
    fn a_line_writes_its_members_in_go_order() {
        let mut out = Vec::new();
        write_line(&mut out, &line("", Some(view("record 0: x <&> \u{2028}")))).expect("write");
        assert_eq!(
            String::from_utf8(out).expect("utf-8"),
            "{\"query\":{\"name\":\"_k._op.example.test.\",\"type\":\"TLSA\"},\
             \"server\":\"192.0.2.53:53\",\"result\":null,\
             \"opkey\":{\"records\":[],\"error\":\"record 0: x <&> \\u2028\"}}\n"
        );
    }
}
