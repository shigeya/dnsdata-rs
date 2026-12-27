//! The verifier and its builder.

use std::fmt;
use std::sync::Arc;

use super::events::{StepEvent, StepHandler};
use super::sig_checks::SigChecker;
use super::{Cache, CutDiscovery, Error, Resolver};
use crate::dnssec::{Clock, RootAnchors, VerifiedSignatures, Zone, builtin_root_anchors};
use crate::zone::Registry;

/// The chain-of-trust walker. Build one with [`Verifier::builder`].
///
/// A verifier holds no global state: its fields are set once by the
/// builder and only read afterwards, and it reads record handlers
/// through a [`Registry`] of its own. Verifiers with different resolvers
/// or trust anchors do not interfere.
pub struct Verifier {
    pub(super) resolver: Box<dyn Resolver>,
    pub(super) anchors: RootAnchors,
    pub(super) clock: Clock,
    pub(super) cache: Option<Arc<dyn Cache>>,
    verified_signatures: Option<Arc<VerifiedSignatures>>,
    pub(super) registry: Registry,
    pub(super) on_step: Option<StepHandler>,
    pub(super) cut_discovery: CutDiscovery,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("anchors", &self.anchors)
            .field("has_cache", &self.cache.is_some())
            .field("verified_signatures", &self.verified_signatures)
            .field("registry", &self.registry)
            .field("has_step_handler", &self.on_step.is_some())
            .field("cut_discovery", &self.cut_discovery)
            .finish_non_exhaustive()
    }
}

impl Verifier {
    /// A builder. A resolver and a clock are required.
    pub fn builder() -> VerifierBuilder {
        VerifierBuilder::default()
    }

    /// An empty zone whose RRSIG checks use the verifier's clock
    /// (RFC 4035 §5.3.1: a signature outside its validity window does
    /// not verify) and the signatures it remembers, and whose handlers come
    /// from the verifier's registry, for the validation whose checks `sigs`
    /// makes.
    pub(super) fn new_zone(&self, sigs: &mut SigChecker) -> Zone {
        let mut z = Zone::with_registry(self.registry.clone());
        z.set_serial(sigs.next_serial());
        z.set_clock(Some(Arc::clone(&self.clock)));
        z.set_verified_signatures(self.verified_signatures.clone());
        z
    }
}

/// Builds a [`Verifier`]; dnsdata-go's `With*` options are its methods.
#[derive(Default)]
pub struct VerifierBuilder {
    resolver: Option<Box<dyn Resolver>>,
    anchors: Option<RootAnchors>,
    clock: Option<Clock>,
    cache: Option<Arc<dyn Cache>>,
    verified_signatures: Option<Arc<VerifiedSignatures>>,
    registry: Option<Registry>,
    zone_handlers: bool,
    on_step: Option<StepHandler>,
    cut_discovery: CutDiscovery,
}

impl VerifierBuilder {
    /// The transport. Required.
    pub fn resolver(mut self, r: impl Resolver + 'static) -> Self {
        self.resolver = Some(Box::new(r));
        self
    }

    /// Replaces the built-in IANA root anchors, e.g. for a test
    /// hierarchy under a private root.
    pub fn trust_anchors(mut self, anchors: RootAnchors) -> Self {
        self.anchors = Some(anchors);
        self
    }

    /// The source of "now", in Unix seconds, that RRSIG validity windows
    /// are compared with. Required: the crate never reads the system
    /// clock (dnsdata-go defaults to `time.Now`). Natively pass the
    /// system time; in a browser, `Date.now()`.
    pub fn clock(mut self, now: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.clock = Some(Arc::new(now));
        self
    }

    /// A cache consulted before every resolver query, shared across
    /// validations (and verifiers) that hold the same `Arc`.
    pub fn cache(mut self, cache: Arc<dyn Cache>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Remembers in `s` the signatures that verify, and skips the public-key
    /// computation for those it holds already, from an earlier validation or
    /// from another verifier. Use it to validate a number of names one after
    /// another: each chain starts at the root, so they share many
    /// signatures. The caller decides how long `s` is used, by creating and
    /// dropping it, as with [`VerifierBuilder::cache`].
    ///
    /// Only the time differs: a validation gives the same result, whatever
    /// `s` holds. The validity window of each signature, the keys and the DS
    /// records are checked each time ([`VerifiedSignatures`]), and a
    /// signature found in `s` counts toward the limit on signature checks as
    /// the others do.
    pub fn verified_signatures(mut self, s: Arc<VerifiedSignatures>) -> Self {
        self.verified_signatures = Some(s);
        self
    }

    /// Reads record handlers through `reg` instead of a registry of the
    /// DNSSEC handlers. `reg` must hold the DNSSEC handlers
    /// ([`Registry::register_dnssec_handlers`]) for validation to
    /// succeed. Cannot be combined with
    /// [`VerifierBuilder::zone_handlers`].
    pub fn registry(mut self, reg: Registry) -> Self {
        self.registry = Some(reg);
        self
    }

    /// Adds the bundled zone handlers (TLSA, SMIMEA, SVCB, HTTPS, …) next
    /// to the DNSSEC handlers. Use it when the resolver returns records
    /// in presentation form without their RDATA octets (e.g. an
    /// in-memory authority built from zone text), so that they encode
    /// for signature checks. A record that does carry its octets is then
    /// encoded by its handler from the presentation form.
    pub fn zone_handlers(mut self) -> Self {
        self.zone_handlers = true;
        self
    }

    /// Streams the steps of every validation to `h`, synchronously, on
    /// the caller's task. The library itself never writes to stdout or
    /// stderr.
    pub fn step_handler(mut self, h: impl Fn(&StepEvent) + 'static) -> Self {
        self.on_step = Some(Box::new(h));
        self
    }

    /// How zone cuts are found (dnsdata-go UP-026): [`CutDiscovery::Label`],
    /// the default, asks for the DS at every name from the top label down
    /// to the query name; [`CutDiscovery::Signer`] follows the RRSIG signer
    /// names and asks for the DS at the zone cuts only.
    pub fn cut_discovery(mut self, mode: CutDiscovery) -> Self {
        self.cut_discovery = mode;
        self
    }

    /// The verifier, or [`Error::Config`] when the resolver or the clock
    /// is missing, or both `registry` and `zone_handlers` are given.
    pub fn build(self) -> Result<Verifier, Error> {
        let resolver = self
            .resolver
            .ok_or_else(|| Error::Config("a resolver is required".to_string()))?;
        let clock = self.clock.ok_or_else(|| {
            Error::Config(
                "a clock is required (the crate does not read the system time)".to_string(),
            )
        })?;
        if self.registry.is_some() && self.zone_handlers {
            return Err(Error::Config(
                "registry and zone_handlers are exclusive".to_string(),
            ));
        }
        let registry = self.registry.unwrap_or_else(|| {
            let mut reg = Registry::with_dnssec_handlers();
            if self.zone_handlers {
                reg.register_zone_handlers();
            }
            reg
        });
        Ok(Verifier {
            resolver,
            anchors: self.anchors.unwrap_or_else(builtin_root_anchors),
            clock,
            cache: self.cache,
            verified_signatures: self.verified_signatures,
            registry,
            on_step: self.on_step,
            cut_discovery: self.cut_discovery,
        })
    }
}
