//! dnsdata-go `resolver/auth/client_test.go`, against loopback servers.

mod common;

use std::time::Duration;

use common::{
    TcpMode, UdpServer, answer_a, build_empty_response, build_response_to,
    build_response_with_authority, now, serve_tcp_once, serve_udp, start_udp_server,
    udp_and_tcp_pair, with_id,
};
use dnsdata::types::{TYPE_A, TYPE_DNSKEY, TYPE_NS};
use dnsdata::verifier::Resolver;
use dnsdata::wire::{FLAG_CD, domain_name_to_wire};
use dnsdata_net::auth::{Client, Error, normalize_addr};

fn client(servers: &[&str], timeout_ms: u64) -> Client {
    Client::builder()
        .servers(servers)
        .timeout(Duration::from_millis(timeout_ms))
        .build()
}

#[tokio::test]
async fn checking_disabled_sets_the_cd_bit() {
    for cd in [false, true] {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let s = seen.clone();
        let srv = start_udp_server(move |_, q| {
            *s.lock().unwrap() = Some(u16::from_be_bytes([q[2], q[3]]));
            vec![now(answer_a(q))]
        })
        .await;
        let c = Client::builder()
            .servers([&srv.addr])
            .checking_disabled(cd)
            .build();
        c.query("example.com.", TYPE_A, None).await.expect("query");
        let flags = seen.lock().unwrap().expect("a query arrived");
        assert_eq!(flags & FLAG_CD != 0, cd, "cd={cd}");
    }
}

#[tokio::test]
async fn no_servers() {
    let err = Client::builder()
        .build()
        .query("example.com.", TYPE_A, None)
        .await
        .unwrap_err();
    assert_eq!(err, Error::NoServers);
}

#[tokio::test]
async fn udp_happy_path() {
    let srv = start_udp_server(|_, q| vec![now(answer_a(q))]).await;
    let resp = client(&[&srv.addr], 500)
        .query("example.com.", TYPE_A, None)
        .await
        .expect("query");
    assert!(resp.len() >= 12);
    assert_ne!(resp[2] & 0x80, 0, "QR bit");
}

#[tokio::test]
async fn tcp_fallback_on_truncation() {
    let Some((udp, tcp)) = udp_and_tcp_pair().await else {
        eprintln!("skipped: port collision (UDP/TCP same port)");
        return;
    };
    let rdata = [192, 0, 2, 5];
    let srv = serve_udp(udp, move |_, q| {
        vec![now(build_response_to(
            q,
            "example.com.",
            TYPE_A,
            300,
            &rdata,
            true,
        ))]
    });
    serve_tcp_once(
        tcp,
        TcpMode::Answer(Box::new(move |q| {
            build_response_to(q, "example.com.", TYPE_A, 300, &rdata, false)
        })),
    );
    let resp = client(&[&srv.addr], 500)
        .query("example.com.", TYPE_A, None)
        .await
        .expect("query");
    assert!(resp.len() >= 12);
    assert_eq!(resp[2] & 0x02, 0, "TCP response has the TC bit");
}

/// A server that truncates over UDP, and answers over TCP with the TC
/// flag set although every record is there; `None` on a port collision.
async fn start_truncating_server() -> Option<UdpServer> {
    let (udp, tcp) = udp_and_tcp_pair().await?;
    let rdata = [192, 0, 2, 5];
    let srv = serve_udp(udp, move |_, q| {
        let resp = build_response_to(q, "example.com.", TYPE_A, 300, &rdata, true);
        vec![now(resp)]
    });
    serve_tcp_once(
        tcp,
        TcpMode::Answer(Box::new(move |q| {
            let mut resp = build_response_to(q, "example.com.", TYPE_A, 300, &rdata, false);
            resp[2] |= 0x02;
            resp
        })),
    );
    Some(srv)
}

/// dnsdata-go `TestClient_TruncatedTCP`: the next server is asked, and
/// without one the query fails.
#[tokio::test]
async fn a_truncated_tcp_reply_is_a_failure_of_the_server() {
    let good = start_udp_server(|_, q| vec![now(answer_a(q))]).await;
    let Some(truncating) = start_truncating_server().await else {
        eprintln!("skipped: port collision (UDP/TCP same port)");
        return;
    };
    let resp = client(&[&truncating.addr, &good.addr], 500)
        .resolve("example.com.", TYPE_A, None)
        .await
        .expect("the second server answers");
    assert_eq!(resp.records.len(), 1);
    assert_eq!(resp.records[0].value, "192.0.2.1");

    let Some(truncating) = start_truncating_server().await else {
        eprintln!("skipped: port collision (UDP/TCP same port)");
        return;
    };
    let err = client(&[&truncating.addr], 500)
        .query("example.com.", TYPE_A, None)
        .await
        .expect_err("truncated over TCP too");
    assert!(err.is_all_servers_failed() && err.is_truncated(), "{err}");
}

#[tokio::test]
async fn fails_over_to_the_next_server() {
    let dead = start_udp_server(|_, _| Vec::new()).await;
    let good = start_udp_server(|_, q| {
        vec![now(build_response_to(
            q,
            "example.com.",
            TYPE_A,
            300,
            &[192, 0, 2, 9],
            false,
        ))]
    })
    .await;
    let resp = client(&[&dead.addr, &good.addr], 200)
        .query("example.com.", TYPE_A, None)
        .await
        .expect("query");
    assert!(resp.len() >= 12);
}

#[tokio::test]
async fn all_servers_fail() {
    let srv = start_udp_server(|_, _| Vec::new()).await;
    let err = client(&[&srv.addr, &srv.addr], 200)
        .query("example.com.", TYPE_A, None)
        .await
        .unwrap_err();
    assert!(err.is_all_servers_failed(), "{err}");
}

#[tokio::test]
async fn resolve_happy_path() {
    // flags 257, protocol 3, algorithm 13, key deadbeef
    let rdata = [0x01, 0x01, 3, 13, 0xde, 0xad, 0xbe, 0xef];
    let srv = start_udp_server(move |_, q| {
        vec![now(build_response_to(
            q,
            "example.com.",
            TYPE_DNSKEY,
            3600,
            &rdata,
            false,
        ))]
    })
    .await;
    let resp = client(&[&srv.addr], 500)
        .resolve("example.com.", TYPE_DNSKEY, None)
        .await
        .expect("resolve");
    assert_eq!(resp.records.len(), 1);
    assert_eq!(resp.records[0].value, "257 3 13 3q2+7w==");
}

#[tokio::test]
async fn resolve_includes_the_authority_section() {
    let ns = domain_name_to_wire("ns.example.com.").unwrap();
    let srv = start_udp_server(move |_, q| {
        vec![now(build_response_with_authority(
            q,
            "www.example.com.",
            TYPE_A,
            &[192, 0, 2, 1],
            "example.com.",
            TYPE_NS,
            &ns,
        ))]
    })
    .await;
    let resp = client(&[&srv.addr], 500)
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
        vec![("www.example.com.", TYPE_A), ("example.com.", TYPE_NS)]
    );
}

#[tokio::test]
async fn resolve_returns_the_rcode_as_data() {
    let srv = start_udp_server(|_, q| {
        vec![now(build_empty_response(
            q,
            "missing.example.",
            TYPE_A,
            0x8183,
        ))]
    })
    .await;
    let resp = client(&[&srv.addr], 500)
        .resolve("missing.example.", TYPE_A, None)
        .await
        .expect("a non-zero RCODE is data, not an error");
    assert_eq!(resp.rcode, 3);
}

#[tokio::test]
async fn resolve_reports_a_reply_that_does_not_parse() {
    // A full header that claims one answer record it does not carry.
    let srv = start_udp_server(|_, q| {
        let mut resp = build_empty_response(q, "example.com.", TYPE_A, 0x8180);
        resp[7] = 1;
        vec![now(resp)]
    })
    .await;
    let err = client(&[&srv.addr], 500)
        .resolve("example.com.", TYPE_A, None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::BadResponse(_)), "{err}");
}

#[tokio::test]
async fn id_mismatch() {
    let srv = start_udp_server(|_, q| vec![now(with_id(answer_a(q), 0xDEAD))]).await;
    let err = client(&[&srv.addr], 300)
        .query("example.com.", TYPE_A, None)
        .await
        .unwrap_err();
    assert!(err.is_id_mismatch(), "{err}");
}

#[test]
fn servers_are_normalised() {
    let c = Client::builder().servers(["1.2.3.4", "5.6.7.8:53"]).build();
    assert_eq!(c.servers(), ["1.2.3.4:53", "5.6.7.8:53"]);
}

#[test]
fn normalize_addr_adds_the_default_port() {
    for (input, want) in [
        ("1.2.3.4", "1.2.3.4:53"),
        ("1.2.3.4:5353", "1.2.3.4:5353"),
        ("[::1]:53", "[::1]:53"),
        ("::1", "[::1]:53"),
    ] {
        assert_eq!(normalize_addr(input), want, "{input}");
    }
}

#[test]
fn resolver_satisfies_the_verifier_resolver() {
    fn is_resolver<R: Resolver + 'static>(_: R) {}
    is_resolver(Client::builder().build().resolver(None));
}

#[tokio::test]
async fn udp_buffer_size_clamps_low_values() {
    let srv = start_udp_server(|_, q| vec![now(answer_a(q))]).await;
    let c = Client::builder()
        .servers([&srv.addr])
        .udp_buffer_size(100)
        .timeout(Duration::from_millis(500))
        .build();
    c.query("example.com.", TYPE_A, None).await.expect("query");
}

#[tokio::test]
async fn tcp_read_prefix_error() {
    let Some((udp, tcp)) = udp_and_tcp_pair().await else {
        eprintln!("skipped: port collision");
        return;
    };
    let srv = serve_udp(udp, |_, q| {
        vec![now(build_response_to(
            q,
            "example.com.",
            TYPE_A,
            300,
            &[192, 0, 2, 1],
            true,
        ))]
    });
    serve_tcp_once(tcp, TcpMode::Close);
    let err = client(&[&srv.addr], 500)
        .query("example.com.", TYPE_A, None)
        .await
        .unwrap_err();
    assert!(err.is_all_servers_failed(), "{err}");
    assert!(err.to_string().contains("tcp"), "{err}");
}

#[tokio::test]
async fn an_invalid_name_is_a_query_error() {
    let long = format!("{}.example.", "a".repeat(64));
    let err = Client::builder()
        .servers(["127.0.0.1"])
        .build()
        .query(&long, TYPE_A, None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Query(_)), "{err}");
}
