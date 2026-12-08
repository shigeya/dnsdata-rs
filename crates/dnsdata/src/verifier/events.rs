//! Step events: the steps of a validation, streamed to a caller's handler.

use std::fmt;

use super::reason::RrsetCheck;
use super::{AliasStep, SigCheck, ValidationResult, Verdict, Verifier};
use crate::types::{TYPE_DNSKEY, TYPE_DS, rr_type_name};

/// The handler set with [`super::VerifierBuilder::step_handler`].
pub type StepHandler = Box<dyn Fn(&StepEvent)>;

/// One step of a validation (dnsdata-go `StepEvent`), e.g. for verbose
/// logging. What `zone` and `detail` hold depends on `kind`; `sig` is set
/// only on [`StepKind::Sig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepEvent {
    /// The kind of step.
    pub kind: StepKind,
    /// The zone or name the step is about.
    pub zone: String,
    /// The check added, on a [`StepKind::Sig`] event.
    pub sig: Option<SigCheck>,
    /// Kind-specific detail.
    pub detail: String,
}

/// The kinds of [`StepEvent`], in the order a walk produces them. With
/// [`CutDiscovery::Signer`](super::CutDiscovery::Signer) the queries come
/// in another order (the answer first, then the DS of each cut from the
/// bottom up) and fewer; the other kinds keep their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StepKind {
    /// `"query"`: a query is sent to the resolver. `zone` is the queried
    /// name, `detail` its type mnemonic.
    Query,
    /// `"cache-hit"`: the cache answered instead. As for `Query`.
    CacheHit,
    /// `"ds"`: the DS RRset of the descent into `zone` was checked.
    /// `detail` is `"verified"` or the failure's reason code (`"error"`
    /// when the check could not be made).
    Ds,
    /// `"dnskey"`: the DNSKEY RRset of `zone` was checked. As for `Ds`.
    Dnskey,
    /// `"zone"`: a step for `zone` was added to the chain; each zone is
    /// reported once, root first.
    Zone,
    /// `"sig"`: a [`SigCheck`] was added to the chain step of `zone`. The
    /// sig events of a validation correspond one to one to the checks in
    /// its chain.
    Sig,
    /// `"alias"`: a CNAME or DNAME was followed. `zone` is the zone that
    /// signed it, `detail` `"<type> <from> -> <target>"`.
    Alias,
    /// `"insecure"`: the verdict is Insecure. `zone` is `insecure_at`,
    /// `detail` `"<reason code>: <reason>"`.
    Insecure,
    /// `"bogus"`: the verdict is Bogus. `zone` is `bogus_at`, `detail` as
    /// for `Insecure`.
    Bogus,
    /// `"answer"`: the last event of a validation that returns no error.
    /// `zone` is the final query name (after aliases), `detail` the
    /// verdict.
    Answer,
    /// `"cut-fallback"`: with
    /// [`CutDiscovery::Signer`](super::CutDiscovery::Signer), the cuts
    /// could not be found from the signers, so the walk asks for the DS of
    /// every name as with `Label`. `zone` is the query name of the hop,
    /// `detail` a [`CutFallback`](super::CutFallback) string. It comes
    /// after the queries made while trying.
    CutFallback,
}

impl StepKind {
    /// The kind's string, as dnsdata-go's `Step*` constants.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::CacheHit => "cache-hit",
            Self::Ds => "ds",
            Self::Dnskey => "dnskey",
            Self::Zone => "zone",
            Self::Sig => "sig",
            Self::Alias => "alias",
            Self::Insecure => "insecure",
            Self::Bogus => "bogus",
            Self::Answer => "answer",
            Self::CutFallback => "cut-fallback",
        }
    }
}

impl fmt::Display for StepKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Verifier {
    /// Hands an event to the step handler, if any. `detail` is built only
    /// when there is one.
    pub(super) fn emit(&self, kind: StepKind, zone: &str, detail: impl FnOnce() -> String) {
        if let Some(h) = &self.on_step {
            h(&StepEvent {
                kind,
                zone: zone.to_string(),
                sig: None,
                detail: detail(),
            });
        }
    }

    /// Reports a query or cache hit for (`name`, `qtype`).
    pub(super) fn emit_lookup(&self, kind: StepKind, name: &str, qtype: u16) {
        self.emit(kind, name, || rr_type_name(qtype));
    }

    /// Reports a check added to the step of `zone`.
    pub(super) fn emit_sig(&self, zone: &str, c: &SigCheck) {
        if let Some(h) = &self.on_step {
            h(&StepEvent {
                kind: StepKind::Sig,
                zone: zone.to_string(),
                sig: Some(c.clone()),
                detail: String::new(),
            });
        }
    }

    /// Reports the outcome of a DS or DNSKEY RRset check.
    pub(super) fn emit_rrset_check(&self, name: &str, rr_type: u16, c: &RrsetCheck, failed: bool) {
        let kind = match rr_type {
            TYPE_DS => StepKind::Ds,
            TYPE_DNSKEY => StepKind::Dnskey,
            _ => return,
        };
        self.emit(kind, name, || match c.code {
            Some(code) if !c.ok => code.as_str().to_string(),
            _ if failed => "error".to_string(),
            _ => "verified".to_string(),
        });
    }

    /// Reports an alias hop.
    pub(super) fn emit_alias(&self, a: &AliasStep) {
        self.emit(StepKind::Alias, &a.zone, || {
            let t = match a.alias_type {
                super::AliasType::Cname => "cname",
                super::AliasType::Dname => "dname",
            };
            format!("{t} {} -> {}", a.from, a.target)
        });
    }

    /// Reports the classification of `result`, ending with
    /// [`StepKind::Answer`].
    pub(super) fn emit_verdict(&self, result: &ValidationResult, qname: &str) {
        let code = || result.reason_code.map_or("", |c| c.as_str());
        match result.verdict {
            Verdict::Bogus => self.emit(StepKind::Bogus, &result.bogus_at, || {
                format!("{}: {}", code(), result.bogus_reason)
            }),
            Verdict::Insecure => self.emit(StepKind::Insecure, &result.insecure_at, || {
                format!("{}: {}", code(), result.insecure_reason)
            }),
            _ => {}
        }
        self.emit(StepKind::Answer, qname, || {
            result.verdict.as_str().to_string()
        });
    }
}
