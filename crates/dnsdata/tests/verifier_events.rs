//! dnsdata-go `verifier/events_test.go`: the step handler.

mod common;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use common::signed::{Chain, block_on, builder, tamper_first_rrsig};
use dnsdata::resolver;
use dnsdata::types::{TYPE_A, TYPE_CNAME, TYPE_DS, TYPE_NSEC};
use dnsdata::verifier::{
    MemoryCache, SigCheck, StepEvent, StepKind, ValidationResult, Verdict, VerifierBuilder,
};

/// Validates `qname` over `chain` (with `extra` applied to the builder)
/// and returns the result and the events seen. Fails if the handler
/// runs after `validate` returned.
fn collect(
    chain: &Chain,
    qname: &str,
    extra: impl FnOnce(VerifierBuilder) -> VerifierBuilder,
) -> (ValidationResult, Vec<StepEvent>) {
    let events = Rc::new(RefCell::new(Vec::new()));
    let returned = Rc::new(Cell::new(false));
    let (sink, flag) = (Rc::clone(&events), Rc::clone(&returned));
    let v = extra(builder(&chain.resolver, chain.anchors.clone()))
        .step_handler(move |e| {
            assert!(!flag.get(), "step handler called after validate returned");
            sink.borrow_mut().push(e.clone());
        })
        .build()
        .expect("verifier");
    let res = block_on(v.validate(qname, TYPE_A)).expect("validate");
    returned.set(true);
    let seen = events.borrow().clone();
    (res, seen)
}

fn events_of(events: &[StepEvent], kind: StepKind) -> Vec<&StepEvent> {
    events.iter().filter(|e| e.kind == kind).collect()
}

#[test]
fn secure_chain() {
    let chain = Chain::new();
    let (res, events) = collect(&chain, "www.example.com.", |b| b);

    let zones: Vec<&str> = events_of(&events, StepKind::Zone)
        .iter()
        .map(|e| e.zone.as_str())
        .collect();
    assert_eq!(zones, [".", "com.", "example.com."], "root to leaf");

    // One sig event per SigCheck, in chain order for a single hop.
    let chain_sigs: Vec<(&str, &SigCheck)> = res
        .chain
        .iter()
        .flat_map(|step| step.signatures.iter().map(|s| (step.zone.as_str(), s)))
        .collect();
    let sigs = events_of(&events, StepKind::Sig);
    assert_eq!(sigs.len(), chain_sigs.len());
    for (i, (e, (zone, sig))) in sigs.iter().zip(&chain_sigs).enumerate() {
        assert_eq!(e.zone, *zone, "sig event {i}");
        assert_eq!(e.sig.as_ref(), Some(*sig), "sig event {i}");
    }

    for kind in [StepKind::Query, StepKind::Ds, StepKind::Dnskey] {
        assert!(!events_of(&events, kind).is_empty(), "no {kind} event");
    }
    let last = events.last().expect("events");
    assert_eq!(last.kind, StepKind::Answer);
    assert_eq!(last.detail, "secure");
}

#[test]
fn alias_and_bogus() {
    let mut chain = Chain::new();
    let alias = "alias.example.com.";
    chain
        .leaf
        .add_signed(alias, 300, TYPE_CNAME, "www.example.com.");
    let cname = chain.leaf.rrset_with_sigs(alias, TYPE_CNAME);
    chain.resolver.set(alias, TYPE_A, cname);
    let www = tamper_first_rrsig(&chain.resolver.get("www.example.com.", TYPE_A));
    chain.resolver.set("www.example.com.", TYPE_A, www);

    let (res, events) = collect(&chain, alias, |b| b);
    assert_eq!(res.verdict, Verdict::Bogus);
    let aliases = events_of(&events, StepKind::Alias);
    assert_eq!(aliases.len(), 1, "{aliases:?}");
    assert_eq!(aliases[0].zone, "example.com.");
    let bogus = events_of(&events, StepKind::Bogus);
    assert_eq!(bogus.len(), 1, "{bogus:?}");
    assert_eq!(bogus[0].zone, res.bogus_at);
    let total: usize = res.chain.iter().map(|s| s.signatures.len()).sum();
    // Over two hops.
    assert_eq!(events_of(&events, StepKind::Sig).len(), total);
}

#[test]
fn cache_hit() {
    let chain = Chain::new();
    let cache = Arc::new(MemoryCache::new());
    let shared = Arc::clone(&cache);
    collect(&chain, "www.example.com.", |b| b.cache(shared));
    let (_, events) = collect(&chain, "www.example.com.", |b| b.cache(cache));
    let hits = events_of(&events, StepKind::CacheHit).len();
    let queries = events_of(&events, StepKind::Query).len();
    assert!(hits > 0 && queries == 0, "{hits} hits, {queries} queries");
}

/// Without a handler (dnsdata-go `WithStepHandler(nil)`) validation runs
/// as usual.
#[test]
fn no_handler_is_a_no_op() {
    let chain = Chain::new();
    let res = block_on(chain.verifier().validate("www.example.com.", TYPE_A)).expect("validate");
    assert_eq!(res.verdict, Verdict::Secure);
}

#[test]
fn insecure() {
    let mut chain = Chain::new();
    let nsec = "j.com. NS RRSIG NSEC";
    chain.com.add_signed("insecure.com.", 3600, TYPE_NSEC, nsec);
    let proof = chain.com.rrset_with_sigs("insecure.com.", TYPE_NSEC);
    chain.resolver.set("insecure.com.", TYPE_DS, proof);
    let (_, events) = collect(&chain, "www.insecure.com.", |b| b);
    let insecure = events_of(&events, StepKind::Insecure);
    assert_eq!(insecure.len(), 1, "{insecure:?}");
    assert_eq!(insecure[0].zone, "insecure.com.");
}

/// A validation that fails (here on a resolver timeout; dnsdata-go
/// cancels the context) emits nothing after it returns.
#[test]
fn not_called_after_error() {
    let chain = Chain::new();
    let returned = Rc::new(Cell::new(false));
    let flag = Rc::clone(&returned);
    let v = builder(&chain.resolver, chain.anchors.clone())
        .step_handler(move |_| assert!(!flag.get(), "called after validate returned"))
        .build()
        .expect("verifier");
    let failure = resolver::Error::Timeout("cancelled".to_string());
    chain.resolver.fail_once(".", failure);
    let err = block_on(v.validate("www.example.com.", TYPE_A)).expect_err("error");
    returned.set(true);
    assert!(err.error.is_chain_timeout(), "{err}");
}
