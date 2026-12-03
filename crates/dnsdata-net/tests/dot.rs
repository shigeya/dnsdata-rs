//! dnsdata-go's `resolver/dot/client_test.go`, against a TLS server on a
//! loopback port with a self-signed certificate made for each test, and
//! the shared signed vectors validated through DoT. Nothing leaves the
//! host.

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use dnsdata::types::{RCODE_NXDOMAIN, TYPE_A};
use dnsdata::verifier::Verifier;
use dnsdata::wire::{FLAG_CD, parse_message};
use dnsdata_net::dot::{Client, normalize_addr};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

const TEST_SERVER_NAME: &str = "dot.test";
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);

/// A self-signed certificate for 127.0.0.1 and dot.test: the DER of the
/// certificate, which a client trusts as its root, and of its key.
struct TestCert {
    der: Vec<u8>,
    key: Vec<u8>,
}

fn test_cert() -> TestCert {
    let key = KeyPair::generate().expect("key");
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![
        SanType::DnsName(TEST_SERVER_NAME.try_into().expect("name")),
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).expect("certificate");
    TestCert {
        der: cert.der().to_vec(),
        key: key.serialize_der(),
    }
}

type Responder = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// A DoT server on a loopback port; it stops when dropped.
struct DotServer {
    addr: String,
    task: JoinHandle<()>,
}

impl Drop for DotServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Serves DNS over TLS: each connection gets one length-prefixed query
/// and the responder's reply (dnsdata-go `startDoTListener`).
async fn start_dot_server(cert: &TestCert, responder: Responder) -> DotServer {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key.clone())),
        )
        .expect("server config");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr").to_string();
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            let (acceptor, responder) = (acceptor.clone(), responder.clone());
            tokio::spawn(async move {
                let Ok(mut conn) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut hdr = [0u8; 2];
                if conn.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut query = vec![0u8; usize::from(u16::from_be_bytes(hdr))];
                if conn.read_exact(&mut query).await.is_err() {
                    return;
                }
                let resp = responder(&query);
                let mut out = u16::try_from(resp.len())
                    .expect("length")
                    .to_be_bytes()
                    .to_vec();
                out.extend_from_slice(&resp);
                let _ = conn.write_all(&out).await;
                let _ = conn.shutdown().await;
            });
        }
    });
    DotServer { addr, task }
}

/// One A record for the question of `query`, with `rcode`.
fn answer_a(query: &[u8], rcode: u16) -> Vec<u8> {
    let q = parse_message(query).expect("query");
    let resp =
        common::build_response_to(query, &q.question.name, TYPE_A, 300, &[192, 0, 2, 1], false);
    let flags = u16::from_be_bytes([resp[2], resp[3]]) | rcode;
    [&resp[..2], &flags.to_be_bytes()[..], &resp[4..]].concat()
}

fn answering(rcode: u16) -> Responder {
    Arc::new(move |q| answer_a(q, rcode))
}

fn has_cd(query: &[u8]) -> bool {
    u16::from_be_bytes([query[2], query[3]]) & FLAG_CD != 0
}

fn new_client(cert: &TestCert, addrs: &[&str]) -> Client {
    Client::builder()
        .servers(addrs)
        .root_certificates([cert.der.clone()])
        .timeout(CLIENT_TIMEOUT)
        .build()
}

#[tokio::test]
async fn resolve() {
    let cert = test_cert();
    let server = start_dot_server(&cert, answering(0)).await;
    let resp = new_client(&cert, &[&server.addr])
        .resolve("www.example.com.", TYPE_A, None)
        .await
        .expect("resolve");
    assert_eq!(resp.rcode, 0);
    assert_eq!(resp.records.len(), 1);
    assert_eq!(resp.records[0].value, "192.0.2.1");
}

#[tokio::test]
async fn an_rcode_is_data() {
    let cert = test_cert();
    let server = start_dot_server(&cert, answering(RCODE_NXDOMAIN)).await;
    let resp = new_client(&cert, &[&server.addr])
        .resolve("nope.example.com.", TYPE_A, None)
        .await
        .expect("resolve");
    assert_eq!(u16::from(resp.rcode), RCODE_NXDOMAIN);
}

/// RFC 8310 strict privacy: the certificate must chain to a trusted root
/// and match the name (or address) the client expects.
#[tokio::test]
async fn the_server_is_authenticated() {
    let cert = test_cert();
    let server = start_dot_server(&cert, answering(0)).await;
    let untrusted = Client::builder()
        .servers([&server.addr])
        .timeout(CLIENT_TIMEOUT)
        .build();
    let mismatch = Client::builder()
        .servers([&server.addr])
        .root_certificates([cert.der.clone()])
        .server_name("other.test")
        .timeout(CLIENT_TIMEOUT)
        .build();
    for (name, c) in [("untrusted root", untrusted), ("name mismatch", mismatch)] {
        let err = c
            .query("www.example.com.", TYPE_A, None)
            .await
            .expect_err(name);
        assert!(
            err.is_transport() && err.is_all_servers_failed(),
            "{name}: {err}"
        );
    }
    Client::builder()
        .servers([&server.addr])
        .root_certificates([cert.der.clone()])
        .server_name(TEST_SERVER_NAME)
        .timeout(CLIENT_TIMEOUT)
        .build()
        .query("www.example.com.", TYPE_A, None)
        .await
        .expect("server name dot.test");
}

#[tokio::test]
async fn checking_disabled_sets_the_cd_bit() {
    let cert = test_cert();
    for cd in [false, true] {
        let seen = Arc::new(AtomicBool::new(!cd));
        let s = Arc::clone(&seen);
        let server = start_dot_server(
            &cert,
            Arc::new(move |q| {
                s.store(has_cd(q), Ordering::SeqCst);
                answer_a(q, 0)
            }),
        )
        .await;
        Client::builder()
            .servers([&server.addr])
            .root_certificates([cert.der.clone()])
            .checking_disabled(cd)
            .build()
            .query("www.example.com.", TYPE_A, None)
            .await
            .expect("query");
        assert_eq!(seen.load(Ordering::SeqCst), cd, "checking_disabled({cd})");
    }
}

#[tokio::test]
async fn fails_over_to_the_next_server() {
    let cert = test_cert();
    let dead = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_addr = dead.local_addr().expect("addr").to_string();
    drop(dead);
    let server = start_dot_server(&cert, answering(0)).await;
    new_client(&cert, &[&dead_addr, &server.addr])
        .query("www.example.com.", TYPE_A, None)
        .await
        .expect("query with a dead first server");
}

#[tokio::test]
async fn an_id_mismatch_is_rejected() {
    let cert = test_cert();
    let server = start_dot_server(
        &cert,
        Arc::new(|q| {
            let resp = answer_a(q, 0);
            [&[resp[0] ^ 0xff][..], &resp[1..]].concat()
        }),
    )
    .await;
    let err = new_client(&cert, &[&server.addr])
        .query("www.example.com.", TYPE_A, None)
        .await
        .expect_err("id mismatch");
    assert!(err.is_id_mismatch(), "{err}");
}

#[tokio::test]
async fn a_short_response_is_rejected() {
    let cert = test_cert();
    let server = start_dot_server(&cert, Arc::new(|_| vec![0, 1, 2])).await;
    let err = new_client(&cert, &[&server.addr])
        .query("www.example.com.", TYPE_A, None)
        .await
        .expect_err("short");
    assert!(err.is_response_too_short(), "{err}");
}

#[tokio::test]
async fn no_servers() {
    let err = Client::builder()
        .build()
        .query("example.com.", TYPE_A, None)
        .await
        .expect_err("no servers");
    assert_eq!(err, dnsdata_net::dot::Error::NoServers);
}

/// dnsdata-go `TestClient_CanceledContext`: a deadline that has passed.
#[tokio::test]
async fn a_passed_deadline_fails_as_a_timeout() {
    let cert = test_cert();
    let server = start_dot_server(&cert, answering(0)).await;
    let err = new_client(&cert, &[&server.addr])
        .query("www.example.com.", TYPE_A, Some(Instant::now()))
        .await
        .expect_err("passed deadline");
    assert!(err.is_timeout(), "{err}");
}

/// A server that accepts the connection and never answers is cut off at
/// the per-server timeout, and the next server is tried.
#[tokio::test]
async fn a_silent_server_times_out() {
    let cert = test_cert();
    let (silent_addr, accept) = start_silent_server().await;
    let server = start_dot_server(&cert, answering(0)).await;
    let started = Instant::now();
    Client::builder()
        .servers([&silent_addr, &server.addr])
        .root_certificates([cert.der.clone()])
        .timeout(Duration::from_millis(300))
        .build()
        .query("www.example.com.", TYPE_A, None)
        .await
        .expect("second server answers");
    assert!(started.elapsed() < Duration::from_secs(2));
    accept.abort();
}

/// A listener that accepts connections and never answers; it holds them
/// until dropped.
async fn start_silent_server() -> (String, JoinHandle<()>) {
    let silent = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = silent.local_addr().expect("addr").to_string();
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((conn, _)) = silent.accept().await {
            held.push(conn);
        }
    });
    (addr, task)
}

/// When the deadline ends the query after an earlier server failed
/// otherwise, the error is still a timeout (the verifier's chain
/// timeout), not the first server's failure.
#[tokio::test]
async fn a_deadline_during_failover_is_a_timeout() {
    let cert = test_cert();
    let dead = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_addr = dead.local_addr().expect("addr").to_string();
    drop(dead);
    let (silent_addr, task) = start_silent_server().await;
    let err = new_client(&cert, &[&dead_addr, &silent_addr])
        .query(
            "www.example.com.",
            TYPE_A,
            Some(Instant::now() + Duration::from_millis(300)),
        )
        .await
        .expect_err("deadline");
    assert!(err.is_timeout() && err.is_all_servers_failed(), "{err}");
    assert!(err.to_string().contains("dial"), "{err}");
    task.abort();
}

/// A fully qualified server name matches the certificate's name, and a
/// per-server timeout too long for the clock does not panic.
#[tokio::test]
async fn a_trailing_dot_and_an_endless_timeout_are_accepted() {
    let cert = test_cert();
    let server = start_dot_server(&cert, answering(0)).await;
    Client::builder()
        .servers([&server.addr])
        .root_certificates([cert.der.clone()])
        .server_name("dot.test.")
        .timeout(Duration::MAX)
        .build()
        .query("www.example.com.", TYPE_A, None)
        .await
        .expect("dot.test. with Duration::MAX");
}

#[test]
fn normalize_addr_adds_port_853() {
    for (input, want) in [
        ("192.0.2.1", "192.0.2.1:853"),
        ("192.0.2.1:8853", "192.0.2.1:8853"),
        ("dns.example", "dns.example:853"),
        ("[2001:db8::1]:5", "[2001:db8::1]:5"),
        ("2001:db8::1", "[2001:db8::1]:853"),
    ] {
        assert_eq!(normalize_addr(input), want, "{input}");
    }
    let c = Client::builder().servers(["192.0.2.1"]).build();
    assert_eq!(c.servers(), ["192.0.2.1:853"]);
}

/// The shared signed vectors validate through DoT: the zones are served
/// from memory behind a TLS server.
#[tokio::test]
async fn the_shared_vectors_validate_through_dot() {
    let cert = test_cert();
    let auth = Arc::new(common::authority());
    let server = start_dot_server(
        &cert,
        Arc::new(move |q| {
            let msg = parse_message(q).expect("query");
            let (name, qtype) = (msg.question.name.clone(), msg.question.rr_type);
            common::encode(q, &auth.respond(&name, qtype), &name, qtype)
        }),
    )
    .await;
    let client = new_client(&cert, &[&server.addr]);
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
