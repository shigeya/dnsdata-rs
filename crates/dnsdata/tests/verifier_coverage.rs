//! dnsdata-go `verifier/coverage_test.go` and `registry_test.go`.
//!
//! Not ported, because Rust has no counterpart: the unknown `Verdict`
//! string (the enum is closed; `verifier_chain` checks the JSON of every
//! verdict) and the process-wide default registry (each verifier owns its
//! registry). `WithClock`, the query-name normalisation and the empty
//! query name are in `verifier_chain`.

mod common;

use std::cell::Cell;
use std::future::ready;
use std::sync::Arc;

use common::signed::{Chain, block_on, builder, tamper_first_rrsig};
use dnsdata::resolver::Response;
use dnsdata::types::{TYPE_A, TYPE_DS};
use dnsdata::verifier::{MemoryCache, Resolver, ResolverFn, Verdict};
use dnsdata::zone::Registry;

/// dnsdata-go `TestResolverFunc_Adapter`.
#[test]
fn resolver_fn_adapter() {
    let called = Cell::new(false);
    let r = ResolverFn(|name: String, qtype: u16| {
        called.set(true);
        assert_eq!((name.as_str(), qtype), ("x.", TYPE_A));
        ready(Ok(Response::default()))
    });
    block_on(r.query("x.", TYPE_A)).expect("query");
    assert!(called.get(), "closure not invoked");
}

/// A tampered RRSIG over the DS RRset of `com.` makes the chain Bogus
/// at `com.`.
#[test]
fn bogus_ds_signature() {
    let chain = Chain::new();
    let ds = tamper_first_rrsig(&chain.resolver.get("com.", TYPE_DS));
    chain.resolver.set("com.", TYPE_DS, ds);
    let res = block_on(chain.verifier().validate("www.example.com.", TYPE_A)).expect("validate");
    assert_eq!(res.verdict, Verdict::Bogus);
    assert_eq!(res.bogus_at, "com.");
}

/// No records and no proof for the leaf: nothing to classify.
#[test]
fn nodata_leaf_is_indeterminate() {
    let chain = Chain::new();
    chain.resolver.set("www.example.com.", TYPE_A, Vec::new());
    let res = block_on(chain.verifier().validate("www.example.com.", TYPE_A)).expect("validate");
    assert_eq!(res.verdict, Verdict::Indeterminate);
}

/// dnsdata-go `TestVerifier_RegistriesAreIndependent`: over one shared
/// cache, a verifier with the DNSSEC handlers and one whose registry
/// knows no DNSSEC type. The first validates, the second cannot read the
/// root DNSKEYs, and neither affects the other. A `Verifier` is not
/// `Sync`, so the runs interleave on one thread.
#[test]
fn registries_are_independent() {
    let chain = Chain::new();
    let cache = Arc::new(MemoryCache::new());
    let good = builder(&chain.resolver, chain.anchors.clone())
        .cache(cache.clone())
        .build()
        .expect("verifier");
    let blind = builder(&chain.resolver, chain.anchors.clone())
        .cache(cache)
        .registry(Registry::new())
        .build()
        .expect("verifier");

    for i in 0..8 {
        let (v, want) = if i % 2 == 0 {
            (&good, Verdict::Secure)
        } else {
            (&blind, Verdict::Bogus)
        };
        let res = block_on(v.validate("www.example.com.", TYPE_A)).expect("validate");
        assert_eq!(res.verdict, want, "run {i}: {}", res.bogus_reason);
    }
}
