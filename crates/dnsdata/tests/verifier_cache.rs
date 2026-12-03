//! dnsdata-go `verifier/cache_test.go`: the in-memory cache and the
//! verifier's use of it. The query counts come from the mock resolver
//! (dnsdata-go wraps its resolver in `countingResolver`).

mod common;

use std::sync::Arc;
use std::thread;

use common::signed::{Chain, block_on, builder};
use dnsdata::types::{CLASS_IN, TYPE_A, TYPE_AAAA};
use dnsdata::verifier::{Cache, MemoryCache, Verdict};
use dnsdata::zone::ResourceRecord;

fn a_record(owner: &str, addr: &str) -> ResourceRecord {
    ResourceRecord::new(owner, 300, CLASS_IN, TYPE_A, addr)
}

#[test]
fn get_miss_returns_none() {
    let c = MemoryCache::new();
    assert_eq!(c.get("example.com.", TYPE_A), None);
    assert_eq!(c.len(), 0);
    assert!(c.is_empty());
}

#[test]
fn round_trip() {
    let c = MemoryCache::new();
    let rr = a_record("example.com.", "192.0.2.1");
    c.put("example.com.", TYPE_A, vec![rr.clone()]);
    assert_eq!(c.get("example.com.", TYPE_A), Some(vec![rr]));
    assert_eq!(c.len(), 1);
}

/// NODATA (no records) is a hit, so callers can tell "asked and got
/// nothing" from "never asked".
#[test]
fn nodata_is_a_hit() {
    let c = MemoryCache::new();
    c.put("nodata.example.com.", TYPE_A, Vec::new());
    assert_eq!(c.get("nodata.example.com.", TYPE_A), Some(Vec::new()));
}

#[test]
fn keyed_by_name_and_type() {
    let c = MemoryCache::new();
    let rr_a = a_record("example.com.", "192.0.2.1");
    let rr_aaaa = ResourceRecord::new("example.com.", 300, CLASS_IN, TYPE_AAAA, "2001:db8::1");
    c.put("example.com.", TYPE_A, vec![rr_a.clone()]);
    c.put("example.com.", TYPE_AAAA, vec![rr_aaaa.clone()]);
    assert_eq!(c.get("example.com.", TYPE_A), Some(vec![rr_a]));
    assert_eq!(c.get("example.com.", TYPE_AAAA), Some(vec![rr_aaaa]));
}

/// Gets and puts from many threads; every writer leaves its entries.
#[test]
fn concurrent_access() {
    const THREADS: usize = 32;
    const PER_THREAD: usize = 100;
    let c = MemoryCache::new();
    thread::scope(|s| {
        for t in 0..THREADS {
            let c = &c;
            s.spawn(move || {
                for i in 0..PER_THREAD {
                    let name = format!("n{}.example.", t * PER_THREAD + i);
                    c.put(&name, TYPE_A, Vec::new());
                    assert!(c.get(&name, TYPE_A).is_some(), "get after put: {name}");
                }
            });
        }
    });
    assert_eq!(c.len(), THREADS * PER_THREAD);
}

/// A second validation of the same name over the same cache queries
/// nothing.
#[test]
fn hits_avoid_resolver_calls() {
    let chain = Chain::new();
    let cache = Arc::new(MemoryCache::new());
    let v = builder(&chain.resolver, chain.anchors.clone())
        .cache(cache.clone())
        .build()
        .expect("verifier");

    let first = block_on(v.validate("www.example.com.", TYPE_A)).expect("first");
    assert_eq!(first.verdict, Verdict::Secure);
    let first_calls = chain.resolver.query_count();
    assert!(first_calls > 0, "the first validation queried nothing");

    let second = block_on(v.validate("www.example.com.", TYPE_A)).expect("second");
    assert_eq!(second.verdict, Verdict::Secure);
    assert_eq!(chain.resolver.query_count(), first_calls);
    assert!(!cache.is_empty());
}

/// Another leaf in the same chain shares the root and TLD lookups.
#[test]
fn shares_ancestor_lookups() {
    let chain = Chain::new();
    let v = builder(&chain.resolver, chain.anchors.clone())
        .cache(Arc::new(MemoryCache::new()))
        .build()
        .expect("verifier");

    block_on(v.validate("www.example.com.", TYPE_A)).expect("first");
    let first_calls = chain.resolver.query_count();
    block_on(v.validate("example.com.", TYPE_A)).expect("second");
    let delta = chain.resolver.query_count() - first_calls;
    // At least the leaf misses, but the root and TLD come from the cache.
    assert!(delta > 0, "all hits");
    assert!(delta < first_calls, "{delta} vs {first_calls}");
}

/// Without a cache (dnsdata-go `WithCache(nil)`) every validation
/// queries.
#[test]
fn no_cache_queries_every_time() {
    let chain = Chain::new();
    let v = chain.verifier();
    block_on(v.validate("www.example.com.", TYPE_A)).expect("first");
    let first_calls = chain.resolver.query_count();
    assert!(first_calls > 0);
    block_on(v.validate("www.example.com.", TYPE_A)).expect("second");
    assert_eq!(chain.resolver.query_count(), 2 * first_calls);
}
