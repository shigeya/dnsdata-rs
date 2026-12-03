//! dnsdata-go `resolver/auth/client_retry_test.go`: UDP retransmission
//! (UP-022), deadlines and cancellation, against loopback servers.

mod common;

use std::time::{Duration, Instant};

use common::{
    RETRY_ATTEMPT_TIMEOUT, TcpMode, after, answer_a, build_response_to, now, serve_tcp_once,
    serve_udp, start_dropping_udp_server, start_udp_server, udp_and_tcp_pair, with_id,
};
use dnsdata::types::TYPE_A;
use dnsdata_net::auth::{Client, DEFAULT_UDP_ATTEMPTS};

fn retry_client(attempts: u32, servers: &[&str]) -> Client {
    Client::builder()
        .servers(servers)
        .timeout(RETRY_ATTEMPT_TIMEOUT)
        .udp_attempts(attempts)
        .build()
}

/// Fewer drops than attempts: the same server answers a retransmission.
#[tokio::test]
async fn succeeds_when_drops_are_below_attempts() {
    const ATTEMPTS: u32 = 3;
    for k in 0..ATTEMPTS as usize {
        let srv = start_dropping_udp_server(k).await;
        let resp = retry_client(ATTEMPTS, &[&srv.addr])
            .query("example.com.", TYPE_A, None)
            .await
            .unwrap_or_else(|e| panic!("k={k}: {e}"));
        assert!(resp.len() >= 12, "k={k}");
        assert_eq!(srv.count(), k + 1, "k={k}: datagrams received");
    }
}

/// As many drops as attempts: the client moves to the next server.
#[tokio::test]
async fn moves_to_the_next_server_after_the_attempts() {
    const ATTEMPTS: u32 = 3;
    let lossy = start_dropping_udp_server(ATTEMPTS as usize).await;
    let good = start_dropping_udp_server(0).await;
    retry_client(ATTEMPTS, &[&lossy.addr, &good.addr])
        .query("example.com.", TYPE_A, None)
        .await
        .expect("query");
    assert_eq!(lossy.count(), ATTEMPTS as usize);
    assert_eq!(good.count(), 1);
}

#[tokio::test]
async fn all_attempts_lost() {
    const ATTEMPTS: u32 = 2;
    let srv = start_dropping_udp_server(1000).await;
    let start = Instant::now();
    let err = retry_client(ATTEMPTS, &[&srv.addr])
        .query("example.com.", TYPE_A, None)
        .await
        .unwrap_err();
    let elapsed = start.elapsed();
    assert!(err.is_all_servers_failed(), "{err}");
    assert!(!err.is_timeout(), "no deadline was given: {err}");
    assert_eq!(srv.count(), ATTEMPTS as usize);
    let minimum = RETRY_ATTEMPT_TIMEOUT * ATTEMPTS;
    assert!(
        elapsed >= minimum,
        "gave up after {elapsed:?}, want ≥ {minimum:?}"
    );
}

/// The caller's deadline bounds the whole query, retransmissions included.
#[tokio::test]
async fn honours_the_deadline() {
    let srv = start_dropping_udp_server(1000).await;
    let c = Client::builder()
        .servers([&srv.addr, &srv.addr])
        .timeout(Duration::from_secs(1))
        .udp_attempts(3)
        .build();
    let start = Instant::now();
    let err = c
        .query(
            "example.com.",
            TYPE_A,
            Some(start + Duration::from_millis(250)),
        )
        .await
        .unwrap_err();
    let elapsed = start.elapsed();
    assert!(err.is_timeout(), "{err}");
    assert!(
        elapsed <= Duration::from_millis(750),
        "returned after {elapsed:?}"
    );
    assert_eq!(srv.count(), 1, "no further attempt after the deadline");
}

/// Dropping the query's future stops it: no retransmission follows
/// (dnsdata-go cancels the context).
#[tokio::test]
async fn dropping_the_future_cancels() {
    let srv = start_dropping_udp_server(1000).await;
    let c = Client::builder()
        .servers([&srv.addr])
        .timeout(Duration::from_millis(200))
        .udp_attempts(3)
        .build();
    let start = Instant::now();
    let cut = tokio::time::timeout(
        Duration::from_millis(100),
        c.query("example.com.", TYPE_A, None),
    )
    .await;
    assert!(cut.is_err(), "the query should still be waiting");
    assert!(start.elapsed() < Duration::from_millis(600));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(srv.count(), 1, "a dropped query sent more datagrams");
}

/// Retransmissions reuse the transaction ID of the first query.
#[tokio::test]
async fn keeps_the_query_id() {
    let srv = start_dropping_udp_server(2).await;
    retry_client(3, &[&srv.addr])
        .query("example.com.", TYPE_A, None)
        .await
        .expect("query");
    let ids = srv.ids();
    assert_eq!(ids.len(), 3);
    assert!(ids.iter().all(|&id| id == ids[0]), "{ids:04x?}");
}

/// An answer to the first transmission that arrives during the second
/// attempt is accepted.
#[tokio::test]
async fn accepts_a_late_answer() {
    let srv = start_udp_server(|n, q| {
        if n == 1 {
            vec![after(RETRY_ATTEMPT_TIMEOUT * 3 / 2, answer_a(q))]
        } else {
            Vec::new()
        }
    })
    .await;
    retry_client(3, &[&srv.addr])
        .query("example.com.", TYPE_A, None)
        .await
        .expect("query");
    assert_eq!(srv.count(), 2);
}

/// A datagram with the wrong ID, or too short to carry one, is skipped
/// and the client keeps reading within the same attempt.
#[tokio::test]
async fn skips_stray_datagrams() {
    let srv = start_udp_server(|_, q| {
        let good = answer_a(q);
        let stray = with_id(good.clone(), common::id_of(&good) ^ 0xFFFF);
        vec![now(stray), now(vec![0x01]), now(good)]
    })
    .await;
    retry_client(1, &[&srv.addr])
        .query("example.com.", TYPE_A, None)
        .await
        .expect("query");
}

/// When only stray datagrams arrive, the error still says an ID mismatch
/// was seen.
#[tokio::test]
async fn only_stray_datagrams_report_id_mismatch() {
    let srv = start_udp_server(|_, q| {
        let resp = answer_a(q);
        let id = common::id_of(&resp) ^ 0xFFFF;
        vec![now(with_id(resp, id))]
    })
    .await;
    let err = retry_client(2, &[&srv.addr])
        .query("example.com.", TYPE_A, None)
        .await
        .unwrap_err();
    assert!(err.is_id_mismatch(), "{err}");
    assert_eq!(srv.count(), 2);
}

/// A wrong-ID datagram followed by a short one still reports both.
#[tokio::test]
async fn id_mismatch_survives_a_later_short_datagram() {
    let srv = start_udp_server(|_, q| {
        let resp = answer_a(q);
        let id = common::id_of(&resp) ^ 0xFFFF;
        vec![now(with_id(resp, id)), now(vec![0x01])]
    })
    .await;
    let err = retry_client(1, &[&srv.addr])
        .query("example.com.", TYPE_A, None)
        .await
        .unwrap_err();
    assert!(err.is_id_mismatch(), "{err}");
    assert!(err.is_response_too_short(), "{err}");
}

/// A deadline that passes during the TCP retry after truncation is
/// reported as a timeout.
#[tokio::test]
async fn tcp_fallback_honours_the_deadline() {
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
            &[],
            true,
        ))]
    });
    let _tcp = serve_tcp_once(tcp, TcpMode::Silent);
    let c = Client::builder()
        .servers([&srv.addr])
        .timeout(Duration::from_secs(1))
        .build();
    let deadline = Instant::now() + Duration::from_millis(200);
    let err = c
        .query("example.com.", TYPE_A, Some(deadline))
        .await
        .unwrap_err();
    assert!(err.is_timeout(), "{err}");
}

/// Fewer than one UDP attempt is raised to a single attempt.
#[tokio::test]
async fn udp_attempts_clamps_to_one() {
    let srv = start_dropping_udp_server(1).await;
    let err = retry_client(0, &[&srv.addr])
        .query("example.com.", TYPE_A, None)
        .await
        .unwrap_err();
    assert!(err.is_all_servers_failed(), "{err}");
    assert_eq!(srv.count(), 1);
}

/// The default client retransmits: one lost datagram is not a failure.
#[tokio::test]
async fn the_default_retransmits() {
    const { assert!(DEFAULT_UDP_ATTEMPTS >= 2) };
    let srv = start_dropping_udp_server(1).await;
    Client::builder()
        .servers([&srv.addr])
        .timeout(RETRY_ATTEMPT_TIMEOUT)
        .build()
        .query("example.com.", TYPE_A, None)
        .await
        .expect("query");
}
