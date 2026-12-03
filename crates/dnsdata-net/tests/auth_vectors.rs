//! The shared signed vectors validated through the auth client, the
//! zones served over UDP on a loopback port: the network path gives the
//! same verdicts as the in-memory authority.

mod common;

use std::time::{Duration, Instant};

use common::{ANCHORS, cases, start_authority_server, start_udp_server, unix_seconds};
use dnsdata::dnssec::read_anchors;
use dnsdata::types::TYPE_A;
use dnsdata::verifier::Verifier;
use dnsdata_net::auth::Client;

#[tokio::test]
async fn signed_vectors_over_udp() {
    let srv = start_authority_server().await;
    let client = Client::builder()
        .servers([&srv.addr])
        .timeout(Duration::from_millis(500))
        .build();
    let all = cases();
    assert!(!all.is_empty());
    for c in all {
        let now = unix_seconds(&c.clock);
        let v = Verifier::builder()
            .resolver(client.resolver(None))
            .trust_anchors(read_anchors(ANCHORS).expect("anchors"))
            .clock(move || now)
            .build()
            .expect("verifier");
        let q = (&c.qname, c.qtype, &c.clock);
        let res = v
            .validate(&c.qname, c.qtype)
            .await
            .unwrap_or_else(|e| panic!("{q:?}: {}", e.error));
        assert_eq!(
            res.verdict.as_str(),
            c.verdict,
            "{q:?}: {}",
            res.bogus_reason
        );
        if let Some(want) = &c.reason_code {
            assert_eq!(
                res.reason_code.map(|r| r.as_str()),
                Some(want.as_str()),
                "{q:?}"
            );
        }
    }
}

/// A server that never answers, with a deadline: the verifier reports
/// a chain timeout, as dnsdata-go does when the context expires.
#[tokio::test]
async fn a_deadline_is_a_chain_timeout() {
    let silent = start_udp_server(|_, _| Vec::new()).await;
    let client = Client::builder()
        .servers([&silent.addr])
        .timeout(Duration::from_secs(1))
        .build();
    let deadline = Instant::now() + Duration::from_millis(200);
    let v = Verifier::builder()
        .resolver(client.resolver(Some(deadline)))
        .trust_anchors(read_anchors(ANCHORS).expect("anchors"))
        .clock(|| 0)
        .build()
        .expect("verifier");
    let err = v.validate("www.example.test.", TYPE_A).await.unwrap_err();
    assert!(err.error.is_chain_timeout(), "{}", err.error);
}
