//! Zone-cut discovery from RRSIG signer names (dnsdata-go UP-026).
//!
//! Ports dnsdata-go `verifier/cut.go`.

use std::collections::{HashMap, HashSet};

use super::chain::normalize_qname;
use super::events::StepKind;
use super::leaf_negative::ancestors_of;
use super::nsec3_hashes::Nsec3Hashes;
use super::sig_checks::SigChecker;
use super::{Error, Verifier};
use crate::dnssec::{Rrsig, equal_canonical_names};
use crate::types::{TYPE_CNAME, TYPE_DNAME, TYPE_DS, TYPE_RRSIG, TYPE_SOA};
use crate::zone::ResourceRecord;

/// How [`Verifier::validate`] finds the zone cuts between the root and the
/// query name. Set it with [`VerifierBuilder::cut_discovery`](super::VerifierBuilder::cut_discovery).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum CutDiscovery {
    /// The default: asks for the DS of every name from the top label down
    /// to the query name, and treats a name without DS (and without a
    /// proof that a delegation there is insecure) as no cut.
    #[default]
    Label,
    /// First asks for the answer, takes the zone that signed it from its
    /// RRSIG signer name, and climbs to the root through the signer names
    /// of the DS RRsets, so it asks for the DS of the actual zone cuts
    /// only. The names found are only where to look: the chain is then
    /// verified from the root down as with `Label`, and the verdict and
    /// `chain` are the same.
    ///
    /// When the answer or a DS RRset on the way gives no usable signer (an
    /// unsigned answer, which may lie below an insecure delegation, among
    /// others) it falls back to `Label` and emits
    /// [`StepKind::CutFallback`]. `evidence` then holds no denial
    /// records of the DS queries at names that are not cuts. Below the
    /// signer's zone, the names `Label` would ask the DS of are tested
    /// against the denial records the answer carried, so an Opt-Out span
    /// there still makes the verdict Insecure (RFC 5155 §9.2); such an
    /// Insecure result's evidence also holds the answer and its RRSIGs,
    /// which `Label` stops before asking for.
    Signer,
}

/// Why [`CutDiscovery::Signer`] fell back to [`CutDiscovery::Label`]: the
/// detail of a [`StepKind::CutFallback`] event.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CutFallback {
    /// `"unsigned"`: the answer carries no RRSIG to take a signer from.
    Unsigned,
    /// `"signer-mismatch"`: the RRSIGs of the answer name more than one
    /// signer.
    SignerMismatch,
    /// `"signer-not-ancestor"`: the signer is neither the query name nor
    /// one of its ancestors.
    SignerNotAncestor,
    /// `"ds-chain"`: climbing from the signer, a DS RRset is missing, has
    /// no RRSIG, names more than one signer, or is signed by a zone that is
    /// not a proper ancestor of its owner.
    DsChain,
    /// `"depth"`: the climb took more steps than the query name has
    /// labels.
    Depth,
}

impl CutFallback {
    /// The reason's string, as dnsdata-go's `CutFallback*` constants.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unsigned => "unsigned",
            Self::SignerMismatch => "signer-mismatch",
            Self::SignerNotAncestor => "signer-not-ancestor",
            Self::DsChain => "ds-chain",
            Self::Depth => "depth",
        }
    }
}

/// What one validation keeps to itself. Unlike a [`Cache`](super::Cache) it
/// lives only for the call.
pub(super) struct Memo {
    /// The records of the lookups made, so that a name asked for while
    /// finding the cuts is not asked for again when the chain is verified;
    /// `None` with [`CutDiscovery::Label`].
    lookups: Option<HashMap<(String, u16), Vec<ResourceRecord>>>,
    pub(super) nsec3_hashes: Nsec3Hashes,
    pub(super) sigs: SigChecker,
    /// What the result's evidence holds: the type, the key and the value.
    pub(super) evidence: HashSet<(u16, String, String)>,
}

impl Memo {
    pub(super) fn new(mode: CutDiscovery) -> Self {
        Self {
            lookups: (mode == CutDiscovery::Signer).then(HashMap::new),
            nsec3_hashes: Nsec3Hashes::default(),
            sigs: SigChecker::default(),
            evidence: HashSet::new(),
        }
    }

    /// Drops what is kept of the answer before. An answer can be as large as
    /// a message, and is not looked at again.
    pub(super) fn next_answer(&mut self) {
        self.sigs.forget();
        self.nsec3_hashes.forget();
    }

    pub(super) fn recall(&self, name: &str, qtype: u16) -> Option<Vec<ResourceRecord>> {
        self.lookups
            .as_ref()?
            .get(&(normalize_qname(name), qtype))
            .cloned()
    }

    pub(super) fn remember(&mut self, name: &str, qtype: u16, records: &[ResourceRecord]) {
        if let Some(m) = &mut self.lookups {
            m.insert((normalize_qname(name), qtype), records.to_vec());
        }
    }
}

impl Verifier {
    /// The zone cuts below the root to descend through: those found from
    /// the signers with [`CutDiscovery::Signer`], from the top down, or
    /// every name from the top label down to `qname` otherwise. The flag
    /// is true in the first case. A fallback is reported with
    /// [`StepKind::CutFallback`].
    pub(super) async fn zone_names(
        &self,
        qname: &str,
        qtype: u16,
        memo: &mut Memo,
    ) -> Result<(Vec<String>, bool), Error> {
        if self.cut_discovery != CutDiscovery::Signer {
            return Ok((super::chain::descendant_zones(qname), false));
        }
        match self.discover_cuts(qname, qtype, memo).await? {
            Ok(cuts) => Ok((cuts, true)),
            Err(fallback) => {
                self.emit(StepKind::CutFallback, qname, || {
                    fallback.as_str().to_string()
                });
                Ok((super::chain::descendant_zones(qname), false))
            }
        }
    }

    /// The zone cuts above `qname` from signer names: the signer of the
    /// answer to (`qname`, `qtype`), then the signer of the DS RRset of
    /// each zone found, up to the root, from the top down without the
    /// root; or the reason to fall back. Nothing here is trusted: the
    /// records go to the memo only, and are verified when the chain is
    /// walked.
    async fn discover_cuts(
        &self,
        qname: &str,
        qtype: u16,
        memo: &mut Memo,
    ) -> Result<Result<Vec<String>, CutFallback>, Error> {
        let answer = self.fetch(qname, qtype, memo).await?;
        let signer = match self.answer_signer(&answer, qname, qtype) {
            Ok(s) => s,
            Err(fallback) => return Ok(Err(fallback)),
        };
        let ancestors = ancestors_of(qname);
        if !ancestors.iter().any(|a| equal_canonical_names(a, &signer)) {
            return Ok(Err(CutFallback::SignerNotAncestor));
        }
        let max_steps = ancestors.len();
        let mut upward = Vec::new();
        let mut name = signer;
        while name != "." {
            if upward.len() >= max_steps {
                return Ok(Err(CutFallback::Depth));
            }
            let ds = self.fetch(&name, TYPE_DS, memo).await?;
            let Some(parent) = self.ds_signer(&ds, &name) else {
                return Ok(Err(CutFallback::DsChain));
            };
            upward.push(name);
            name = parent;
        }
        upward.reverse();
        Ok(Ok(upward))
    }

    /// The one signer of the RRSIGs that cover the answer to (`qname`,
    /// `qtype`): those over the `qtype` RRset at `qname`; else over a CNAME
    /// at `qname`; else over a DNAME at a proper ancestor of `qname` (the
    /// CNAME synthesised from it has none); else, for a negative answer,
    /// over the SOA, signed by the SOA's own zone. RRSIGs over other
    /// owners' records, such as the target RRset a recursive resolver adds
    /// after an alias, are not looked at. Neither are the RRSIGs of NSEC /
    /// NSEC3 records: a referral carries the parent's NSEC (with no SOA),
    /// and taking its signer would end the walk above the cut.
    fn answer_signer(
        &self,
        records: &[ResourceRecord],
        qname: &str,
        qtype: u16,
    ) -> Result<String, CutFallback> {
        let sigs = self.rrsigs_of(records);
        let ancestors = ancestors_of(qname);
        let proper = &ancestors[1..];
        let matchers: [&SigMatch; 4] = [
            &|rr, s| s.type_covered == qtype && equal_canonical_names(&rr.label, qname),
            &|rr, s| s.type_covered == TYPE_CNAME && equal_canonical_names(&rr.label, qname),
            &|rr, s| {
                s.type_covered == TYPE_DNAME
                    && proper.iter().any(|a| equal_canonical_names(a, &rr.label))
            },
            &|rr, s| s.type_covered == TYPE_SOA && equal_canonical_names(&rr.label, &s.signer),
        ];
        for matcher in matchers {
            let signers = signers_where(&sigs, matcher);
            match signers.len() {
                0 => continue,
                1 => return Ok(signers.into_iter().next().unwrap_or_default()),
                _ => return Err(CutFallback::SignerMismatch),
            }
        }
        Err(CutFallback::Unsigned)
    }

    /// The zone that signed the DS RRset of `name` in `records`, when there
    /// is a DS, every RRSIG over it names the same signer, and that signer
    /// is a proper ancestor of `name`.
    fn ds_signer(&self, records: &[ResourceRecord], name: &str) -> Option<String> {
        let has_ds = records
            .iter()
            .any(|rr| rr.rr_type == TYPE_DS && equal_canonical_names(&rr.label, name));
        if !has_ds {
            return None;
        }
        let signers = signers_where(&self.rrsigs_of(records), &|rr, s| {
            s.type_covered == TYPE_DS && equal_canonical_names(&rr.label, name)
        });
        let [parent] = signers.as_slice() else {
            return None;
        };
        ancestors_of(name)[1..]
            .iter()
            .any(|a| equal_canonical_names(a, parent))
            .then(|| parent.clone())
    }

    /// The RRSIG records of `records` that parse, with their values.
    fn rrsigs_of<'a>(&self, records: &'a [ResourceRecord]) -> Vec<(&'a ResourceRecord, Rrsig)> {
        records
            .iter()
            .filter(|rr| rr.rr_type == TYPE_RRSIG)
            .filter_map(|rr| {
                let h = rr.handler(&self.registry)?;
                let sig = h.as_any().downcast_ref::<Rrsig>()?.clone();
                Some((rr, sig))
            })
            .collect()
    }
}

/// Selects the RRSIGs whose signer is looked at.
type SigMatch<'a> = dyn Fn(&ResourceRecord, &Rrsig) -> bool + 'a;

/// The distinct signer names (normalised) of the RRSIGs that match, in
/// the order first seen.
fn signers_where(sigs: &[(&ResourceRecord, Rrsig)], matcher: &SigMatch<'_>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (rr, s) in sigs {
        if !matcher(rr, s) {
            continue;
        }
        let name = normalize_qname(&s.signer);
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}
