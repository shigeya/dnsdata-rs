//! DNSSEC chain validation: walks the chain of trust from the root zone
//! down to a (qname, qtype), classifies the outcome as a [`Verdict`], and
//! surfaces the evidence (DS / DNSKEY / RRSIG records) used on the way.
//!
//! Mirrors dnsdata-go's `verifier` package; [`ValidationResult`] (Go's
//! `Result`) serialises to the same JSON ([`ValidationResult::to_json`]).
//!
//! # Architecture
//!
//! The walker does not depend on a transport. A caller-supplied
//! [`Resolver`] returns the records for a (name, type); the verifier
//! assembles them into per-zone [`crate::dnssec::Zone`]s and checks the
//! signatures with that module. The resolver is async so that a browser
//! `fetch` can back it; the crate depends on no async runtime, and a
//! validation is a plain future.
//!
//! # Scope
//!
//! - Positive validation: every zone from the root to the query name has
//!   a usable DNSKEY RRset, and the RRset is signed by its zone's keys.
//! - NSEC / NSEC3 negative proofs: no DS at a delegation (Insecure, with
//!   the matching NSEC / NSEC3, or a closest encloser proof whose NSEC3
//!   covering the next closer name has the opt-out flag, RFC 5155 §8.6,
//!   §8.9), NODATA at the leaf ([`Verdict::SecureNoData`]), and NXDOMAIN
//!   with the closest-encloser and wildcard proofs
//!   ([`Verdict::SecureNxDomain`]).
//! - The types 128 to 255, such as * (255), are in no type bitmap: a query
//!   for one is [`Verdict::Indeterminate`] at a name that has records
//!   (RFC 6840 §4.2).
//! - A denial, or the proof of a wildcard answer, whose next closer name is
//!   covered by an NSEC3 with the opt-out flag does not rule out an
//!   unsigned delegation there: the verdict is [`Verdict::Insecure`] with
//!   [`ReasonCode::OptOut`] (RFC 5155 §9.2).
//! - CNAME / DNAME chasing up to [`MAX_ALIAS_HOPS`], each hop in
//!   [`ValidationResult::aliases`]; the verdict is the worst of all hops,
//!   and loops and over-long chains are Bogus.
//! - Wildcard-synthesised answers (the RRSIG that verifies has a Labels
//!   field below the name's label count, not counting a leading asterisk
//!   label): the next closer name must be proven absent. With the proof the
//!   verdict stays Secure and [`ValidationResult::wildcard`] is set;
//!   without it the answer is Bogus.
//! - A pluggable [`Cache`] consulted before every query; [`MemoryCache`]
//!   is an unbounded in-memory one. A cache hit feeds the evidence just
//!   as a fresh fetch does. Resolver errors are never cached.
//! - A [`VerifiedSignatures`] that validations of a number of names can
//!   share: the public-key computation for a signature that verified before,
//!   such as those of the root zone, is not made again. Every other check is,
//!   so the result is the same.
//!
//! RFC 5011 trust-anchor rollover is out of scope.
//!
//! # Differences from dnsdata-go
//!
//! - Options are builder methods ([`Verifier::builder`]); a clock is
//!   required, since the crate never reads the system time.
//! - There is no `context.Context`: dropping the future cancels a
//!   validation, and a resolver that runs out of time answers
//!   [`crate::resolver::Error::Timeout`] ([`Error::ChainTimeout`]).
//! - `validate` returns the result gathered so far with its error, in
//!   [`ValidateError`].
//! - Records are copied into each zone rather than shared by pointer.
//!
//! The verifier holds no global state and writes nothing to stdout,
//! stderr or the file system.
//!
//! [`VerifiedSignatures`]: crate::dnssec::VerifiedSignatures

mod alias;
mod answer;
mod cache;
mod chain;
mod cut;
mod errors;
mod events;
mod leaf_negative;
mod negative;
mod negative_soa;
mod nsec3_hashes;
mod reason;
mod resolver;
mod result;
mod sig_checks;
mod sigcheck;
mod signed;
mod verdict;
#[allow(clippy::module_inception)]
mod verifier;
mod wildcard;

pub use cache::{Cache, MemoryCache};
pub use chain::MAX_ALIAS_HOPS;
pub use cut::{CutDiscovery, CutFallback};
pub use errors::{Error, Failure, ValidateError};
pub use events::{StepEvent, StepHandler, StepKind};
pub use reason::ReasonCode;
pub use resolver::{QueryFuture, Resolver, ResolverFn};
pub use result::{
    AliasStep, AliasType, Answer, AnswerRecord, AnswerSignature, DsSummary, Evidence, KeySummary,
    NegativeSoa, SigCheck, ValidationResult, WildcardInfo, ZoneStep,
};
pub use verdict::Verdict;
pub use verifier::{Verifier, VerifierBuilder};
