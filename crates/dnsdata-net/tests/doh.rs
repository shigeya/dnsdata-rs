//! dnsdata-go's `resolver/doh` tests (`client_test.go`,
//! `resolve_test.go`), against a hand-written HTTP/1.1 server on a
//! loopback port (with TLS and a self-signed certificate for the `https`
//! cases), and the shared signed vectors validated through DoH. Nothing
//! leaves the host.

mod common;
mod tls_common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dnsdata::types::{TYPE_A, TYPE_DNSKEY, TYPE_NS};
use dnsdata::verifier::{self, MemoryCache, Verifier};
use dnsdata::wire::{FLAG_CD, domain_name_to_wire, parse_message};
use dnsdata_net::doh::{Client, DEFAULT_USER_AGENT, Error, MEDIA_TYPE};
use tls_common::{TestCert, test_cert};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a server that is told to hold a request keeps it open.
const HOLD: Duration = Duration::from_secs(5);

/// What the stub provider answers (dnsdata-go `stubResponse`): a header
/// only, returned as is.
const STUB: [u8; 12] = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];

/// A request as the test server read it.
#[derive(Debug, Clone, Default)]
struct Request {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The raw HTTP response to a request; empty to hold the request open.
type Handler = Arc<dyn Fn(&Request) -> Vec<u8> + Send + Sync>;

/// An HTTP server on a loopback port; it stops when dropped.
struct HttpServer {
    url: String,
    task: JoinHandle<()>,
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Serves `http://127.0.0.1:<port>/dns-query`.
async fn start_http(handler: Handler) -> HttpServer {
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}/dns-query", ln.local_addr().expect("addr"));
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            tokio::spawn(serve(tcp, handler.clone()));
        }
    });
    HttpServer { url, task }
}

/// Serves `https://127.0.0.1:<port>/dns-query` with `cert`, offering
/// ALPN `http/1.1`; the protocol each connection settled on goes to
/// `alpn`.
async fn start_https(
    cert: &TestCert,
    handler: Handler,
    alpn: Arc<Mutex<Vec<String>>>,
) -> HttpServer {
    let acceptor = tls_common::acceptor(cert, &[b"http/1.1"]);
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("https://{}/dns-query", ln.local_addr().expect("addr"));
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            let (acceptor, handler, alpn) = (acceptor.clone(), handler.clone(), alpn.clone());
            tokio::spawn(async move {
                let Ok(conn) = acceptor.accept(tcp).await else {
                    return;
                };
                let proto = conn.get_ref().1.alpn_protocol().unwrap_or(b"none");
                alpn.lock()
                    .expect("lock")
                    .push(String::from_utf8_lossy(proto).into_owned());
                serve(conn, handler).await;
            });
        }
    });
    HttpServer { url, task }
}

/// Reads one request (headers and a Content-Length body) and writes the
/// handler's response.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(s: S, handler: Handler) {
    let mut r = BufReader::new(s);
    let mut req = Request::default();
    let mut line = String::new();
    if r.read_line(&mut line).await.is_err() {
        return;
    }
    let mut parts = line.split_whitespace();
    req.method = parts.next().unwrap_or("").to_owned();
    req.target = parts.next().unwrap_or("").to_owned();
    loop {
        line.clear();
        if r.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if let Some((n, v)) = l.split_once(':') {
            req.headers.push((n.trim().to_owned(), v.trim().to_owned()));
        }
    }
    let len = req
        .header("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    req.body = vec![0; len];
    if r.read_exact(&mut req.body).await.is_err() {
        return;
    }
    let resp = handler(&req);
    if resp.is_empty() {
        tokio::time::sleep(HOLD).await;
        return;
    }
    let s = r.get_mut();
    let _ = s.write_all(&resp).await;
    let _ = s.shutdown().await;
}

/// A 200 response carrying `body` as a DNS message.
fn dns_ok(body: &[u8]) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {MEDIA_TYPE}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

/// A response with `status` and a short text body.
fn status(code: u16) -> Vec<u8> {
    format!("HTTP/1.1 {code} Oops\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nboom")
        .into_bytes()
}

fn answering(f: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Handler {
    Arc::new(move |req| dns_ok(&f(&req.body)))
}

fn stub() -> Handler {
    answering(|_| STUB.to_vec())
}

fn new_client(urls: &[&str]) -> Client {
    Client::builder()
        .providers(urls)
        .timeout(CLIENT_TIMEOUT)
        .build()
}

/// dnsdata-go `TestClient_Query_ReturnsResponseBytes`, and the request
/// it sends: a POST of the query with the DoH media type.
#[tokio::test]
async fn query_posts_the_message_and_returns_the_response_bytes() {
    let seen = Arc::new(Mutex::new(None));
    let s = Arc::clone(&seen);
    let server = start_http(Arc::new(move |req| {
        *s.lock().expect("lock") = Some(req.clone());
        dns_ok(&STUB)
    }))
    .await;
    let out = new_client(&[&server.url])
        .query("example.com.", TYPE_A, None)
        .await
        .expect("query");
    assert_eq!(out, STUB);
    let req = seen.lock().expect("lock").clone().expect("request");
    assert_eq!(
        (req.method.as_str(), req.target.as_str()),
        ("POST", "/dns-query")
    );
    assert_eq!(req.header("content-type"), Some(MEDIA_TYPE));
    assert_eq!(req.header("accept"), Some(MEDIA_TYPE));
    assert_eq!(req.header("user-agent"), Some(DEFAULT_USER_AGENT));
    let host = server
        .url
        .strip_prefix("http://")
        .and_then(|u| u.strip_suffix("/dns-query"));
    assert_eq!(req.header("host"), host);
    let q = parse_message(&req.body).expect("query message");
    assert_eq!(
        (q.question.name.as_str(), q.question.rr_type),
        ("example.com.", TYPE_A)
    );
}

/// dnsdata-go `TestClient_WithCheckingDisabled`.
#[tokio::test]
async fn checking_disabled_sets_the_cd_bit() {
    for cd in [false, true] {
        let seen = Arc::new(Mutex::new(None));
        let s = Arc::clone(&seen);
        let server = start_http(answering(move |q| {
            *s.lock().expect("lock") = Some(u16::from_be_bytes([q[2], q[3]]) & FLAG_CD != 0);
            STUB.to_vec()
        }))
        .await;
        Client::builder()
            .providers([&server.url])
            .checking_disabled(cd)
            .build()
            .query("example.com.", TYPE_A, None)
            .await
            .expect("query");
        assert_eq!(
            *seen.lock().expect("lock"),
            Some(cd),
            "checking_disabled({cd})"
        );
    }
}

/// dnsdata-go `TestClient_QueryRaw_FailsOver`.
#[tokio::test]
async fn fails_over_after_a_bad_status() {
    let bad = start_http(Arc::new(|_| status(500))).await;
    let good = start_http(stub()).await;
    let out = new_client(&[&bad.url, &good.url])
        .query("example.com.", TYPE_A, None)
        .await
        .expect("query");
    assert_eq!(out, STUB);
}

/// A provider that answers with one A record and the TC flag set, and
/// counts its queries.
async fn start_truncating(count: &Arc<AtomicUsize>) -> HttpServer {
    let count = Arc::clone(count);
    start_http(answering(move |q| {
        count.fetch_add(1, Ordering::SeqCst);
        let mut resp = common::answer_a(q);
        resp[2] |= 0x02;
        resp
    }))
    .await
}

/// dnsdata-go `TestClient_TruncatedFailsOver` and
/// `TestClient_TruncatedByEveryProvider`: even with every record there, a
/// message with the TC flag is that provider's failure.
#[tokio::test]
async fn a_truncated_message_is_a_failure_of_the_provider() {
    let count = Arc::new(AtomicUsize::new(0));
    let truncating = start_truncating(&count).await;
    let good = start_http(answering(common::answer_a)).await;
    let resp = new_client(&[&truncating.url, &good.url])
        .resolve("example.com.", TYPE_A, None)
        .await
        .expect("the second provider answers");
    assert_eq!(resp.records.len(), 1);
    assert_eq!(count.load(Ordering::SeqCst), 1);

    let err = new_client(&[&truncating.url])
        .query("example.com.", TYPE_A, None)
        .await
        .expect_err("truncated");
    assert!(err.is_all_providers_failed() && err.is_truncated(), "{err}");
}

/// dnsdata-go `TestVerifier_TruncatedIsNotAVerdictNorCached`.
#[tokio::test]
async fn a_truncated_message_is_no_verdict_and_is_not_cached() {
    let count = Arc::new(AtomicUsize::new(0));
    let truncating = start_truncating(&count).await;
    let cache = Arc::new(MemoryCache::new());
    let v = Verifier::builder()
        .resolver(new_client(&[&truncating.url]).resolver(None))
        .cache(cache.clone())
        .clock(|| 0)
        .build()
        .expect("verifier");
    for queries in 1..=2 {
        let err = v
            .validate("example.com.", TYPE_A)
            .await
            .expect_err("no verdict");
        assert!(
            matches!(err.error, verifier::Error::Resolver(_)),
            "{}",
            err.error
        );
        assert_eq!(count.load(Ordering::SeqCst), queries);
    }
    assert!(cache.is_empty());
}

/// dnsdata-go `TestClient_QueryRaw_AllProvidersFail`.
#[tokio::test]
async fn all_providers_failing_keeps_the_first_error() {
    let bad = start_http(Arc::new(|_| status(500))).await;
    let err = new_client(&[&bad.url, &bad.url])
        .query("example.com.", TYPE_A, None)
        .await
        .expect_err("all fail");
    assert!(err.is_all_providers_failed(), "{err}");
    assert!(err.is_unexpected_status(), "{err}");
    assert!(err.to_string().contains("HTTP 500"), "{err}");
}

/// dnsdata-go `TestClient_QueryRaw_EmptyQueryBytes`.
#[tokio::test]
async fn an_empty_query_is_sent_as_is() {
    let server = start_http(stub()).await;
    let out = new_client(&[&server.url])
        .query_raw(&[], None)
        .await
        .expect("query_raw");
    assert_eq!(out, STUB);
}

/// dnsdata-go `TestClient_Query_ContentType` (UF-046).
#[tokio::test]
async fn a_content_type_is_compared_as_a_media_type() {
    for (content_type, accepted) in [
        ("Application/DNS-Message", true),
        ("application/dns-message; charset=utf-8", true),
        ("application/dns-message ;x=y", true),
        ("application/dns-messagexyz", false),
        ("application/dns", false),
    ] {
        let server = start_http(Arc::new(move |_| {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
                STUB.len()
            );
            [head.as_bytes(), &STUB[..]].concat()
        }))
        .await;
        let got = new_client(&[&server.url])
            .query("example.com.", TYPE_A, None)
            .await;
        assert_eq!(got.is_ok(), accepted, "{content_type}: {got:?}");
    }
}

/// dnsdata-go `TestClient_Query_UnexpectedContentType`.
#[tokio::test]
async fn another_content_type_is_rejected() {
    let server = start_http(Arc::new(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\nnot dns".to_vec()
    }))
    .await;
    let err = new_client(&[&server.url])
        .query("example.com.", TYPE_A, None)
        .await
        .expect_err("content type");
    assert!(err.is_unexpected_content_type(), "{err}");
}

/// Parameters after the media type are accepted, and a chunked body is
/// read whole.
#[tokio::test]
async fn a_chunked_body_with_a_charset_is_read() {
    let server = start_http(Arc::new(|_| {
        let mut r = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {MEDIA_TYPE}; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .into_bytes();
        for part in [&STUB[..5], &STUB[5..]] {
            r.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            r.extend_from_slice(part);
            r.extend_from_slice(b"\r\n");
        }
        r.extend_from_slice(b"0\r\n\r\n");
        r
    }))
    .await;
    let out = new_client(&[&server.url])
        .query("example.com.", TYPE_A, None)
        .await
        .expect("chunked");
    assert_eq!(out, STUB);
}

/// dnsdata-go `TestClient_Query_InvalidQName`.
#[tokio::test]
async fn an_invalid_name_is_a_query_error() {
    let server = start_http(stub()).await;
    let long = format!("{}.example.com.", "a".repeat(70));
    let err = new_client(&[&server.url])
        .query(&long, TYPE_A, None)
        .await
        .expect_err("label too long");
    assert!(matches!(err, Error::Query(_)), "{err}");
}

/// dnsdata-go `TestClient_Query_ContextCancel`: a provider that holds
/// the request is cut off at the deadline.
#[tokio::test]
async fn a_deadline_cuts_a_held_request() {
    let server = start_http(Arc::new(|_| Vec::new())).await;
    // Building the client reads the system trust store: not timed.
    let client = new_client(&[&server.url]);
    let started = Instant::now();
    let err = client
        .query(
            "example.com.",
            TYPE_A,
            Some(Instant::now() + Duration::from_millis(50)),
        )
        .await
        .expect_err("deadline");
    assert!(err.is_all_providers_failed() && err.is_timeout(), "{err}");
    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(dnsdata::resolver::Error::from(err).is_timeout());
}

/// A provider that holds the request is cut off at the per-provider
/// timeout, and the next one is tried.
#[tokio::test]
async fn a_silent_provider_times_out() {
    let silent = start_http(Arc::new(|_| Vec::new())).await;
    let good = start_http(stub()).await;
    let started = Instant::now();
    Client::builder()
        .providers([&silent.url, &good.url])
        .timeout(Duration::from_millis(300))
        .build()
        .query("example.com.", TYPE_A, None)
        .await
        .expect("second provider answers");
    assert!(started.elapsed() < Duration::from_secs(2));
}

/// When the deadline ends the query after an earlier provider failed
/// otherwise, the error is still a timeout.
#[tokio::test]
async fn a_deadline_during_failover_is_a_timeout() {
    let dead = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_url = format!("http://{}/dns-query", dead.local_addr().expect("addr"));
    drop(dead);
    let silent = start_http(Arc::new(|_| Vec::new())).await;
    let err = new_client(&[&dead_url, &silent.url])
        .query(
            "example.com.",
            TYPE_A,
            Some(Instant::now() + Duration::from_millis(300)),
        )
        .await
        .expect_err("deadline");
    assert!(err.is_timeout() && err.is_all_providers_failed(), "{err}");
    assert!(err.to_string().contains("dial"), "{err}");
}

/// Over TLS the provider is authenticated, and HTTP/1.1 is what ALPN
/// settles on.
#[tokio::test]
async fn https_providers_are_authenticated() {
    let cert = test_cert();
    let alpn = Arc::new(Mutex::new(Vec::new()));
    let server = start_https(&cert, stub(), Arc::clone(&alpn)).await;
    let out = Client::builder()
        .providers([&server.url])
        .root_certificates([cert.der.clone()])
        .timeout(CLIENT_TIMEOUT)
        .build()
        .query("example.com.", TYPE_A, None)
        .await
        .expect("https");
    assert_eq!(out, STUB);
    assert_eq!(*alpn.lock().expect("lock"), ["http/1.1"]);
    let err = new_client(&[&server.url])
        .query("example.com.", TYPE_A, None)
        .await
        .expect_err("untrusted root");
    assert!(err.is_transport() && err.is_all_providers_failed(), "{err}");
}

/// dnsdata-go `TestClient_Resolve_ParsesDNSKEYAnswer`.
#[tokio::test]
async fn resolve_parses_a_dnskey_answer() {
    let server = start_http(answering(|q| {
        let rdata = [&[1, 1, 3, 13][..], &[0xde, 0xad, 0xbe, 0xef]].concat();
        common::build_response_to(q, "example.com.", TYPE_DNSKEY, 3600, &rdata, false)
    }))
    .await;
    let resp = new_client(&[&server.url])
        .resolve("example.com.", TYPE_DNSKEY, None)
        .await
        .expect("resolve");
    assert_eq!(resp.records.len(), 1);
    let rr = &resp.records[0];
    assert_eq!(
        (rr.label.as_str(), rr.rr_type, rr.ttl),
        ("example.com.", TYPE_DNSKEY, 3600)
    );
    assert_eq!(rr.value, "257 3 13 3q2+7w==");
}

/// dnsdata-go `TestClient_Resolve_IncludesAuthoritySection`.
#[tokio::test]
async fn resolve_includes_the_authority_section() {
    let server = start_http(answering(|q| {
        let ns = domain_name_to_wire("ns.example.com.").expect("name");
        common::build_response_with_authority(
            q,
            "www.example.com.",
            TYPE_A,
            &[192, 0, 2, 1],
            "example.com.",
            TYPE_NS,
            &ns,
        )
    }))
    .await;
    let resp = new_client(&[&server.url])
        .resolve("www.example.com.", TYPE_A, None)
        .await
        .expect("resolve");
    let got: Vec<_> = resp
        .records
        .iter()
        .map(|r| (r.label.as_str(), r.rr_type))
        .collect();
    assert_eq!(
        got,
        [("www.example.com.", TYPE_A), ("example.com.", TYPE_NS)]
    );
}

/// dnsdata-go `TestClient_Resolve_PropagatesRCODE`.
#[tokio::test]
async fn resolve_keeps_the_rcode_as_data() {
    let server = start_http(answering(|q| {
        common::build_empty_response(q, "missing.example.", TYPE_A, 0x8183)
    }))
    .await;
    let resp = new_client(&[&server.url])
        .resolve("missing.example.", TYPE_A, None)
        .await
        .expect("an RCODE is not an error");
    assert_eq!(resp.rcode, 3);
}

/// dnsdata-go `TestClient_Resolve_RejectsMalformedResponse`.
#[tokio::test]
async fn resolve_rejects_a_malformed_response() {
    let server = start_http(answering(|_| vec![0, 1, 2])).await;
    let err = new_client(&[&server.url])
        .resolve("example.com.", TYPE_A, None)
        .await
        .expect_err("malformed");
    assert!(err.is_bad_response(), "{err}");
}

/// The shared signed vectors validate through DoH: the zones are served
/// from memory behind the HTTP server.
#[tokio::test]
async fn the_shared_vectors_validate_through_doh() {
    let auth = Arc::new(common::authority());
    let server = start_http(answering(move |q| {
        let msg = parse_message(q).expect("query");
        let (name, qtype) = (msg.question.name.clone(), msg.question.rr_type);
        common::encode(q, &auth.respond(&name, qtype), &name, qtype)
    }))
    .await;
    let client = new_client(&[&server.url]);
    let anchors = dnsdata::dnssec::read_anchors(common::ANCHORS).expect("anchors");
    for c in common::cases() {
        let now = common::unix_seconds(&c.clock);
        let v = Verifier::builder()
            .resolver(client.resolver(None))
            .trust_anchors(anchors.clone())
            .clock(move || now)
            .build()
            .expect("verifier");
        let res = v.validate(&c.qname, c.qtype).await.expect("validate");
        assert_eq!(res.verdict.as_str(), c.verdict, "{} {}", c.qname, c.qtype);
    }
}
