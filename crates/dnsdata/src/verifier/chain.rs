//! The chain walk: from the root's DNSKEYs down to the query name, then
//! the leaf.

use std::collections::HashSet;

use super::cut::Memo;
use super::events::StepKind;
use super::leaf_negative::{ancestors_of, prove_no_data, prove_nx_domain};
use super::negative::{Denial, handler_as, is_qtype_or_meta, prove_no_ds};
use super::reason::bogus_outcome;
use super::sig_checks::{SigChecker, rrsigs_over};
use super::verdict::combine_verdicts;
use super::wildcard::check_wildcard;
use super::{
    AliasStep, Answer, DsSummary, Error, KeySummary, NegativeSoa, ReasonCode, SigCheck,
    ValidateError, ValidationResult, Verdict, Verifier, WildcardInfo, ZoneStep,
};
use crate::codec::hex_decode;
use crate::dnssec::{
    Dnskey, Ds, KeyVerifyMode, Nsec, RootAnchors, Rrsig, Zone, equal_canonical_names,
    supports_algorithm, supports_digest_type,
};
use crate::resolver;
use crate::types::{
    CLASS_IN, TYPE_CNAME, TYPE_DNAME, TYPE_DNSKEY, TYPE_DS, TYPE_NS, TYPE_NSEC, TYPE_RRSIG,
    TYPE_SOA, rr_type_name,
};
use crate::wire::{canonical_labels, canonical_name, domain_name_to_wire};
use crate::zone::ResourceRecord;
use crate::zone::text::strip_ascii_whitespace;

/// The most CNAME / DNAME redirects one validation follows. RFC 1035
/// leaves the limit to implementations; validators settle near 8–16.
/// A name seen twice is caught earlier as a loop.
pub const MAX_ALIAS_HOPS: usize = 10;

/// NXDOMAIN, which the walk reads as "no records" and proves itself.
const RCODE_NXDOMAIN: u8 = 3;

impl Verifier {
    /// Walks the chain of trust from the root down to (`qname`, `qtype`),
    /// classifies the outcome, and returns the evidence gathered.
    ///
    /// CNAME and DNAME redirects are followed up to [`MAX_ALIAS_HOPS`];
    /// each is recorded in `aliases` and the verdict is the worst of all
    /// hops. A name seen twice is Bogus (`alias-loop`).
    ///
    /// An error means no verdict could be formed (the resolver failed or
    /// timed out, the query name is empty or has no wire form, a check could
    /// not be carried out); a Bogus or Insecure verdict is not an error, and its
    /// [`ValidationResult::err`] names the cause.
    pub async fn validate(
        &self,
        qname: &str,
        qtype: u16,
    ) -> Result<ValidationResult, ValidateError> {
        check_qname(qname).map_err(|error| ValidateError {
            error,
            result: None,
        })?;
        let mut result = ValidationResult::default();
        match self.walk(qname, qtype, &mut result).await {
            Ok(()) => Ok(result),
            Err(error) => Err(ValidateError {
                error,
                result: Some(Box::new(result)),
            }),
        }
    }

    /// The hops of a validation, following aliases.
    async fn walk(
        &self,
        qname: &str,
        qtype: u16,
        result: &mut ValidationResult,
    ) -> Result<(), Error> {
        let mut memo = Memo::new(self.cut_discovery);
        let mut current = normalize_qname(qname);
        let mut seen = HashSet::new();
        let mut combined: Option<Verdict> = None;
        for _ in 0..=MAX_ALIAS_HOPS {
            if !seen.insert(current.clone()) {
                set_bogus(
                    result,
                    &current,
                    "alias loop detected",
                    Some(ReasonCode::AliasLoop),
                );
                self.emit_verdict(result, &current);
                return Ok(());
            }
            let mut outcome = self
                .validate_one_hop(&current, qtype, result, &mut memo)
                .await?;
            if let Some(beyond) = memo.sigs.outcome(&current) {
                outcome = beyond;
                result.insecure_reason.clear();
            }
            let verdict =
                combined.map_or(outcome.verdict, |c| combine_verdicts(c, outcome.verdict));
            combined = Some(verdict);
            if let Some(mut alias) = outcome.alias.take() {
                alias.verdict = outcome.verdict;
                self.emit_alias(&alias);
                current = alias.target.clone();
                result.aliases.push(alias);
                continue;
            }
            apply_outcome(result, outcome, verdict);
            self.emit_verdict(result, &current);
            return Ok(());
        }
        set_bogus(
            result,
            &current,
            &format!("alias chain exceeded {MAX_ALIAS_HOPS} hops"),
            Some(ReasonCode::AliasLimit),
        );
        self.emit_verdict(result, &current);
        Ok(())
    }

    /// One walk from the root to `qname` and its leaf resolution. It adds
    /// to the chain and evidence of `result` but leaves the verdict and
    /// aliases to the caller.
    async fn validate_one_hop(
        &self,
        qname: &str,
        qtype: u16,
        result: &mut ValidationResult,
        memo: &mut Memo,
    ) -> Result<HopOutcome, Error> {
        let Some(root) = self.validate_root(result, memo).await? else {
            return Ok(bogus_outcome(
                result.bogus_at.clone(),
                result.bogus_reason.clone(),
                result.reason_code,
            ));
        };
        // With CutDiscovery::Signer, only the cuts found from the signers
        // (see zone_names).
        let (names, by_signer) = self.zone_names(qname, qtype, memo).await?;
        let mut zone = root;
        let mut zone_name = ".".to_string();
        for child in names {
            // The DS at a zone cut is data of the parent zone, whose keys
            // sign it (RFC 4035 §2.4): a query for it ends there.
            let step = Step {
                parent_name: &zone_name,
                child: &child,
                wants_ds: qtype == TYPE_DS && child == qname,
            };
            let descent = self.descend_into(&zone, step, result, memo).await?;
            if let Some(beyond) = memo.sigs.outcome(qname) {
                return Ok(beyond);
            }
            match descent {
                Descent::Descended {
                    answer,
                    zone: z,
                    ksk,
                    sigs,
                } => {
                    self.add_step(
                        result,
                        summarize_zone(&child, Some(&z), Some(&answer), Some(&ksk), sigs),
                    );
                    zone = z;
                    zone_name = child;
                }
                Descent::Bogus {
                    answer,
                    zone: z,
                    sigs,
                } => {
                    self.add_step(
                        result,
                        summarize_zone(&child, z.as_ref(), Some(&answer), None, sigs),
                    );
                    let reason = if result.bogus_reason.is_empty() {
                        "DS or DNSKEY verification failed".to_string()
                    } else {
                        result.bogus_reason.clone()
                    };
                    return Ok(bogus_outcome(child, reason, result.reason_code));
                }
                Descent::Insecure(code) => {
                    return Ok(HopOutcome {
                        verdict: Verdict::Insecure,
                        insecure_at: child,
                        insecure_reason: result.insecure_reason.clone(),
                        reason_code: Some(code),
                        ..HopOutcome::default()
                    });
                }
                // Not a zone cut: most often qname itself, but also an
                // empty non-terminal between two cuts (e.g. "ad.jp."
                // between "jp." and "wide.ad.jp."). Deeper names are
                // tried against the same zone.
                Descent::NoCut => {}
            }
        }
        let leaf = Leaf {
            zone_name: &zone_name,
            qname,
            qtype,
            by_signer,
        };
        self.resolve_leaf(&zone, &leaf, result, memo).await
    }

    /// Loads the answer to (`qname`, `qtype`), one of the deepest zone
    /// `apex`, and returns a terminal verdict, or an alias hop. A CNAME at
    /// `qname` and a DNAME at an ancestor are followed; without an RRset or
    /// an alias, an NSEC / NSEC3 proof decides. The verdict comes from this
    /// answer alone. With cuts found by the signers, the no-DS test the
    /// label walk would have made below the zone runs first
    /// ([`insecure_below`]).
    async fn resolve_leaf(
        &self,
        apex: &Zone,
        leaf: &Leaf<'_>,
        result: &mut ValidationResult,
        memo: &mut Memo,
    ) -> Result<HopOutcome, Error> {
        let Leaf {
            zone_name,
            qname,
            qtype,
            by_signer,
        } = *leaf;
        let (z, added) = self
            .load_answer((apex, zone_name), qname, qtype, result, memo)
            .await?;
        let z = &z;
        if by_signer && let Some(hop) = insecure_below(z, zone_name, qname, result, memo) {
            return Ok(hop);
        }
        if added > 0 {
            return self.positive_leaf(z, zone_name, qname, qtype, result, memo);
        }
        // DNAME first: a DNAME answer also carries the CNAME synthesised
        // from it, which has no RRSIG of its own (RFC 6672 §5.3.1), so
        // trying the CNAME first would report the signed DNAME as Bogus.
        if let Some(hop) = self.through_dname(z, zone_name, qname, qtype, result, memo)? {
            return Ok(hop);
        }
        if follows_cname(qtype)
            && let Some(hop) = self.try_cname(z, zone_name, qname, result, memo)?
        {
            return Ok(hop);
        }
        let (verdict, denial) = if let Some(d) = prove_no_data(z, zone_name, qname, qtype, memo) {
            (Verdict::SecureNoData, d)
        } else if let Some(d) = prove_nx_domain(z, zone_name, qname, memo) {
            (Verdict::SecureNxDomain, d)
        } else {
            return Ok(HopOutcome::default());
        };
        Ok(self.denial_outcome(verdict, denial, z, zone_name, memo))
    }

    /// The verdict on an RRset that came back: Secure when it verifies
    /// (and, for a wildcard expansion, the next closer name is proven
    /// absent, RFC 4035 §5.3.4), Bogus otherwise. An RRSIG is not signed
    /// itself (RFC 4035 §2.2), so an answer of RRSIGs is neither.
    fn positive_leaf(
        &self,
        z: &Zone,
        zone_name: &str,
        qname: &str,
        qtype: u16,
        result: &mut ValidationResult,
        memo: &mut Memo,
    ) -> Result<HopOutcome, Error> {
        if qtype == TYPE_RRSIG || (qtype == TYPE_NSEC && holds_parent_nsec(z, qname)) {
            return Ok(HopOutcome::default());
        }
        let rrset = (qname, qtype);
        let sigs = &mut memo.sigs;
        let check = self.check_rrset(z, zone_name, rrset, KeyVerifyMode::None, result, sigs)?;
        if !check.ok {
            // The CNAME synthesised from a DNAME has no RRSIG.
            if qtype == TYPE_CNAME
                && let Some(hop) = self.through_dname(z, zone_name, qname, qtype, result, memo)?
            {
                return Ok(hop);
            }
            self.add_zone_sigs(result, zone_name, check.sigs);
            return Ok(bogus_outcome(
                zone_name,
                format!("RRSIG over {qname}/{} did not verify", rr_type_name(qtype)),
                check.code,
            ));
        }
        let proven = self.proven_wildcard(z, zone_name, rrset, check.sigs, result, memo);
        let wildcard = match proven {
            Ok(wildcard) => wildcard,
            Err(failed) => return Ok(*failed),
        };
        let answer = self.build_answer(z, zone_name, qname, qtype, &mut memo.sigs)?;
        Ok(HopOutcome {
            verdict: Verdict::Secure,
            wildcard,
            answer: Some(answer),
            ..HopOutcome::default()
        })
    }

    /// The hop of a DNAME above `qname`, if there is one. A query for the
    /// CNAME does not go on at the DNAME's target: `qname` has a CNAME, the
    /// one synthesised from the DNAME (RFC 6672 §3.1). It has no RRSIG to
    /// make it a Secure answer, so the hop is Indeterminate once the DNAME
    /// has verified.
    fn through_dname(
        &self,
        z: &Zone,
        zone_name: &str,
        qname: &str,
        qtype: u16,
        result: &mut ValidationResult,
        memo: &mut Memo,
    ) -> Result<Option<HopOutcome>, Error> {
        let hop = self.try_dname(z, zone_name, qname, result, memo)?;
        Ok(hop.map(|hop| match hop.alias {
            Some(_) if qtype == TYPE_CNAME => HopOutcome::default(),
            _ => hop,
        }))
    }

    /// The outcome of a hop that ends in `denial`, proven in `z`:
    /// `verdict`, or Insecure when the proof rests on an Opt-Out span (RFC
    /// 5155 §9.2).
    fn denial_outcome(
        &self,
        verdict: Verdict,
        denial: Denial,
        z: &Zone,
        zone_name: &str,
        memo: &mut Memo,
    ) -> HopOutcome {
        if let Some(span) = denial.span {
            return span.outcome();
        }
        HopOutcome {
            verdict,
            negative_reason: denial.reason,
            negative_soa: self.negative_soa(z, zone_name, &mut memo.sigs),
            ..HopOutcome::default()
        }
    }

    /// One level of the chain: the DS RRset for `child` in `parent`,
    /// verified under the parent's keys, then the child's DNSKEY RRset,
    /// verified under a key that matches a DS.
    ///
    /// Without DS records, an NSEC / NSEC3 proof of no DS in the same
    /// response makes `child` an insecure delegation; without one,
    /// `child` is taken as no zone cut, and so it is with DS records when
    /// they are what the query is for (`wants_ds`).
    ///
    /// `parent` holds the DNSKEYs of the parent zone; the DS or the proof
    /// comes from the answer to the DS query alone.
    async fn descend_into(
        &self,
        parent: &Zone,
        step: Step<'_>,
        result: &mut ValidationResult,
        memo: &mut Memo,
    ) -> Result<Descent, Error> {
        let Step {
            parent_name,
            child,
            wants_ds,
        } = step;
        let (answer, ds_count) = self
            .load_answer((parent, parent_name), child, TYPE_DS, result, memo)
            .await?;
        if ds_count == 0 {
            return Ok(no_ds_descent(&answer, parent_name, child, result, memo));
        }
        if wants_ds {
            return Ok(Descent::NoCut);
        }

        let rrset = (child, TYPE_DS);
        let checks = &mut memo.sigs;
        let ds_check = self.check_rrset(
            &answer,
            parent_name,
            rrset,
            KeyVerifyMode::None,
            result,
            checks,
        )?;
        let mut sigs = ds_check.sigs;
        if !ds_check.ok {
            result.bogus_reason =
                format!("DS rrset for {child} did not verify under {parent_name}");
            result.reason_code = ds_check.code;
            return Ok(Descent::Bogus {
                answer,
                zone: None,
                sigs,
            });
        }
        if let Err(failed) = check_wildcard(&answer, parent_name, rrset, memo) {
            if failed.verdict == Verdict::Insecure {
                result.insecure_reason = failed.insecure_reason;
                return Ok(Descent::Insecure(ReasonCode::OptOut));
            }
            result.bogus_reason = failed.bogus_reason;
            result.reason_code = failed.reason_code;
            return Ok(Descent::Bogus {
                answer,
                zone: None,
                sigs,
            });
        }
        if ds_set_unusable(&answer, child) {
            result.insecure_reason = format!(
                "no DS for {child} at {parent_name} has a supported algorithm and digest type"
            );
            return Ok(Descent::Insecure(ReasonCode::DsUnsupported));
        }

        // The child zone gets no parent: the keys that may sign its
        // DNSKEY RRset are exactly those matched below, against the DS
        // RRset that has just verified, and no other DS in the answer
        // counts.
        let mut zone = self.new_zone(&mut memo.sigs);
        let key_records = self.fetch(child, TYPE_DNSKEY, memo).await?;
        apply_records(&key_records, &mut zone, child, TYPE_DNSKEY, result, memo);

        // Trust exactly the keys that match a DS as KSKs: the DNSKEY
        // RRset must verify under one of them.
        let ksks = match match_ksk_with_ds(&zone, &answer, child, &mut memo.sigs) {
            Ok(k) => k,
            Err(e) => {
                result.bogus_reason = e.message;
                result.reason_code = Some(e.code);
                return Ok(Descent::Bogus {
                    answer,
                    zone: Some(zone),
                    sigs,
                });
            }
        };
        memo.sigs.trust(child, &ksks);
        let rrset = (child, TYPE_DNSKEY);
        let checks = &mut memo.sigs;
        let key_check =
            self.check_rrset(&zone, child, rrset, KeyVerifyMode::Ksk, result, checks)?;
        let ksk = signing_ksk(&ksks, &key_check.sigs);
        sigs.extend(key_check.sigs);
        if !key_check.ok {
            result.bogus_reason =
                format!("DNSKEY rrset for {child} did not verify under its own KSK");
            result.reason_code = key_check.code;
            return Ok(Descent::Bogus {
                answer,
                zone: Some(zone),
                sigs,
            });
        }
        let zone = self.with_verified_keys(&zone, child, &mut memo.sigs);
        Ok(Descent::Descended {
            answer,
            zone,
            ksk,
            sigs,
        })
    }

    /// A zone holding, of the records of `z`, the answer to the DNSKEY
    /// query for the zone named `name`, the DNSKEY RRset at `name`, which
    /// has just verified, with its RRSIGs. Signatures over the zone's data
    /// are checked with these keys from now on ([`SigChecker::set_keys`]).
    fn with_verified_keys(&self, z: &Zone, name: &str, sigs: &mut SigChecker) -> Zone {
        let mut out = self.new_zone(sigs);
        for rr in z.find_rr_set(name, TYPE_DNSKEY) {
            out.add_rr(rr.clone());
        }
        for (rr, _) in rrsigs_over(z, name, TYPE_DNSKEY, name) {
            out.add_rr(rr.clone());
        }
        sigs.set_keys(&out, name);
        out
    }

    /// The answer to (`name`, `qtype`), a query in the zone `apex` of the
    /// given name, as a zone of its own, with the count of
    /// [`apply_records`]. The answers of one zone are not joined: each
    /// carries all that its data or its denial takes (RFC 4035 §3.1,
    /// RFC 5155 §7.2), and a server may give the same RRset other data or
    /// signatures in the next. Only the DNSKEY RRset at the apex is the one
    /// that `apex` holds, which the walk has verified.
    async fn load_answer(
        &self,
        (apex, apex_name): (&Zone, &str),
        name: &str,
        qtype: u16,
        result: &mut ValidationResult,
        memo: &mut Memo,
    ) -> Result<(Zone, usize), Error> {
        let mut z = self.new_zone(&mut memo.sigs);
        if qtype == TYPE_DNSKEY && equal_canonical_names(name, apex_name) {
            for rr in apex.all_records() {
                z.add_rr(rr.clone());
            }
        }
        let records = self.fetch(name, qtype, memo).await?;
        let count = apply_records(&records, &mut z, name, qtype, result, memo);
        Ok((z, count))
    }

    /// Loads the root DNSKEY RRset, matches it against the trust anchors
    /// and verifies its signature. Adds the root's step to the chain;
    /// `None` (with the Bogus verdict set on `result`) when the root does
    /// not validate.
    async fn validate_root(
        &self,
        result: &mut ValidationResult,
        memo: &mut Memo,
    ) -> Result<Option<Zone>, Error> {
        let mut root = self.new_zone(&mut memo.sigs);
        let records = self.fetch(".", TYPE_DNSKEY, memo).await?;
        apply_records(&records, &mut root, ".", TYPE_DNSKEY, result, memo);
        let ksks = match match_ksk_with_anchors(&root, &self.anchors, &mut memo.sigs) {
            Ok(k) => k,
            Err(reason) => {
                self.add_step(
                    result,
                    summarize_zone(".", Some(&root), None, None, Vec::new()),
                );
                set_bogus(result, ".", &reason, Some(ReasonCode::TrustAnchorMismatch));
                return Ok(None);
            }
        };
        memo.sigs.trust(".", &ksks);
        let rrset = (".", TYPE_DNSKEY);
        let checks = &mut memo.sigs;
        let check = self.check_rrset(&root, ".", rrset, KeyVerifyMode::Ksk, result, checks)?;
        if !check.ok {
            self.add_step(
                result,
                summarize_zone(".", Some(&root), None, None, check.sigs),
            );
            set_bogus(
                result,
                ".",
                "root DNSKEY rrset signature did not verify",
                check.code,
            );
            return Ok(None);
        }
        let ksk = signing_ksk(&ksks, &check.sigs);
        self.add_step(
            result,
            summarize_zone(".", Some(&root), None, Some(&ksk), check.sigs),
        );
        Ok(Some(self.with_verified_keys(&root, ".", &mut memo.sigs)))
    }

    /// The records for (`name`, `qtype`): from the validation's memo
    /// ([`CutDiscovery::Signer`](super::CutDiscovery::Signer) only, no
    /// event), else from the cache when it has them, otherwise from the
    /// resolver (and then cached). What is fetched goes to the memo.
    /// Resolver errors are never cached.
    ///
    /// Only the records of class IN, the class asked for, are returned: an
    /// RRSIG is for an RRset of its own class (RFC 4035 §5.3.1), and neither
    /// a key nor data of another class is an answer (UF-069).
    pub(super) async fn fetch(
        &self,
        name: &str,
        qtype: u16,
        memo: &mut Memo,
    ) -> Result<Vec<ResourceRecord>, Error> {
        let mut records = self.lookup(name, qtype, memo).await?;
        records.retain(|rr| rr.class == CLASS_IN);
        Ok(records)
    }

    /// [`Verifier::fetch`] with the records of every class.
    async fn lookup(
        &self,
        name: &str,
        qtype: u16,
        memo: &mut Memo,
    ) -> Result<Vec<ResourceRecord>, Error> {
        if let Some(records) = memo.recall(name, qtype) {
            return Ok(records);
        }
        if let Some(records) = self.cache.as_ref().and_then(|c| c.get(name, qtype)) {
            self.emit_lookup(StepKind::CacheHit, name, qtype);
            memo.remember(name, qtype, &records);
            return Ok(records);
        }
        self.emit_lookup(StepKind::Query, name, qtype);
        let resp = self
            .resolver
            .query(name, qtype)
            .await
            .map_err(|e| match e {
                resolver::Error::Timeout(m) => Error::ChainTimeout(m),
                e => Error::Resolver(e.to_string()),
            })?;
        // A non-zero RCODE other than NXDOMAIN (SERVFAIL, REFUSED, …)
        // proves nothing (RFC 4035 §5). NXDOMAIN and NODATA are "no
        // records" and need their own proofs.
        if resp.rcode != 0 && resp.rcode != RCODE_NXDOMAIN {
            return Err(Error::Resolver(format!("RCODE={}", resp.rcode)));
        }
        if let Some(c) = &self.cache {
            c.put(name, qtype, resp.records.clone());
        }
        memo.remember(name, qtype, &resp.records);
        Ok(resp.records)
    }
}

/// What [`Verifier::descend_into`] looks at: `child` below the zone
/// `parent_name`. With `wants_ds` the query is for the DS of `child`.
#[derive(Clone, Copy)]
struct Step<'a> {
    parent_name: &'a str,
    child: &'a str,
    wants_ds: bool,
}

/// What [`Verifier::resolve_leaf`] resolves: (`qname`, `qtype`) in the zone
/// `zone_name`, whose cuts were found from the signers when `by_signer`.
#[derive(Clone, Copy)]
struct Leaf<'a> {
    zone_name: &'a str,
    qname: &'a str,
    qtype: u16,
    by_signer: bool,
}

/// Stands in, with cuts found from the signers, for the DS lookups the
/// label walk makes at the names below `zone_name` down to `qname`: each
/// of them, from the top down, gets the same no-DS test (RFC 4035 §5.4,
/// RFC 5155 §8.9, §9.2) against the denial records the answer carried
/// into `zone`. A name shown to be a delegation without DS, or one with a
/// closest encloser proof whose next closer name is covered by an Opt-Out
/// NSEC3, makes the hop Insecure there, as the label walk would.
fn insecure_below(
    zone: &Zone,
    zone_name: &str,
    qname: &str,
    result: &mut ValidationResult,
    memo: &mut Memo,
) -> Option<HopOutcome> {
    let mut below = zone_name == ".";
    for name in descendant_zones(qname) {
        if !below {
            below = equal_canonical_names(&name, zone_name);
            continue;
        }
        if let Descent::Insecure(code) = no_ds_descent(zone, zone_name, &name, result, memo) {
            return Some(HopOutcome {
                verdict: Verdict::Insecure,
                insecure_at: name,
                insecure_reason: result.insecure_reason.clone(),
                reason_code: Some(code),
                ..HopOutcome::default()
            });
        }
    }
    None
}

/// Whether a query for `qtype` goes on at the target of a CNAME (RFC 1034
/// §3.6.2): not one for the CNAME or for *, which the CNAME matches, nor
/// for the types that are at the same name as it (RFC 4035 §2.5).
fn follows_cname(qtype: u16) -> bool {
    !matches!(qtype, TYPE_CNAME | TYPE_NSEC | TYPE_RRSIG) && !is_qtype_or_meta(qtype)
}

/// Whether `z` holds, at `name`, the NSEC of the parent side of a zone cut:
/// NS without SOA (RFC 4035 §5.2). A server of both zones may answer a
/// query for the NSEC with it, alone or next to the child's (RFC 4035 §3),
/// but it does not list the types at `name`, so such an answer is neither
/// Secure nor Bogus. Its signature is not looked at: the verdict,
/// Indeterminate, is that of an answer without the record.
fn holds_parent_nsec(z: &Zone, name: &str) -> bool {
    z.find_rr_set(name, TYPE_NSEC)
        .iter()
        .filter_map(|rr| handler_as::<Nsec>(z, rr))
        .any(|n| n.covers_type(TYPE_NS) && !n.covers_type(TYPE_SOA))
}

/// The inner outcome of one hop: a terminal verdict, or an alias to
/// follow when `alias` is set.
#[derive(Debug, Clone, Default)]
pub(super) struct HopOutcome {
    pub(super) verdict: Verdict,
    pub(super) bogus_at: String,
    pub(super) bogus_reason: String,
    pub(super) insecure_at: String,
    pub(super) insecure_reason: String,
    pub(super) negative_reason: String,
    pub(super) negative_soa: Option<NegativeSoa>,
    pub(super) reason_code: Option<ReasonCode>,
    pub(super) alias: Option<AliasStep>,
    pub(super) wildcard: Option<WildcardInfo>,
    /// The verified RRset of a terminal positive hop.
    pub(super) answer: Option<Answer>,
}

/// The outcome of one descent step. `answer` is the one to the DS query.
enum Descent {
    /// The child validated.
    Descended {
        answer: Zone,
        zone: Zone,
        ksk: Dnskey,
        sigs: Vec<SigCheck>,
    },
    /// An insecure delegation, with its reason code: the parent proved
    /// there is no DS, a closest encloser proof for the child has its next
    /// closer name covered by an Opt-Out NSEC3, or no DS is usable.
    Insecure(ReasonCode),
    /// No DS and no proof: the child is not a zone cut.
    NoCut,
    /// DS or DNSKEY verification failed. `zone` is the child once its
    /// DNSKEYs were loaded; `sigs` the checks made.
    Bogus {
        answer: Zone,
        zone: Option<Zone>,
        sigs: Vec<SigCheck>,
    },
}

/// Sets the combined verdict and carries over the terminal hop's
/// diagnostics, which overwrite earlier ones so the reported place
/// matches the verdict.
fn apply_outcome(result: &mut ValidationResult, o: HopOutcome, combined: Verdict) {
    result.verdict = combined;
    let keep = |dst: &mut String, src: String| {
        if !src.is_empty() {
            *dst = src;
        }
    };
    keep(&mut result.bogus_at, o.bogus_at);
    keep(&mut result.bogus_reason, o.bogus_reason);
    keep(&mut result.insecure_at, o.insecure_at);
    keep(&mut result.insecure_reason, o.insecure_reason);
    keep(&mut result.negative_reason, o.negative_reason);
    if o.reason_code.is_some() {
        result.reason_code = o.reason_code;
    }
    if o.wildcard.is_some() {
        result.wildcard = o.wildcard;
    }
    if result.verdict == Verdict::Secure {
        result.answer = o.answer;
    }
    if matches!(
        result.verdict,
        Verdict::SecureNoData | Verdict::SecureNxDomain
    ) {
        result.negative_soa = o.negative_soa;
    }
}

/// Records a Bogus verdict decided outside a hop outcome.
fn set_bogus(result: &mut ValidationResult, at: &str, reason: &str, code: Option<ReasonCode>) {
    result.verdict = Verdict::Bogus;
    result.bogus_at = at.to_string();
    result.bogus_reason = reason.to_string();
    result.reason_code = code;
}

/// Classifies a `child` for which `parent` returned no DS: an insecure
/// delegation when a no-DS proof verifies, otherwise no zone cut.
fn no_ds_descent(
    parent: &Zone,
    parent_name: &str,
    child: &str,
    result: &mut ValidationResult,
    memo: &mut Memo,
) -> Descent {
    // A name below a DNAME is never a zone cut (RFC 6672 §2.4), and the
    // denial records of the DNAME owner say nothing about it (RFC 6840
    // §4.1). Leaf resolution follows the DNAME.
    if below_dname(parent, child) {
        return Descent::NoCut;
    }
    match prove_no_ds(parent, parent_name, child, memo) {
        Some((code, reason)) => {
            result.insecure_reason = reason;
            Descent::Insecure(code)
        }
        None => Descent::NoCut,
    }
}

/// Whether `z` holds a DNAME at a proper ancestor of `name`. Whether it
/// verifies is left to leaf resolution: skipping a no-DS proof can only
/// make the verdict stricter.
fn below_dname(z: &Zone, name: &str) -> bool {
    ancestors_of(name)
        .iter()
        .filter(|anc| !equal_canonical_names(anc, name))
        .any(|anc| !z.find_rr_set(anc, TYPE_DNAME).is_empty())
}

/// The authenticated KSK that signed a DNSKEY RRset: the first of `ksks`
/// named by a verified RRSIG in `sigs`, or else the first of `ksks`
/// (which a verified RRset rules out).
fn signing_ksk(ksks: &[Dnskey], sigs: &[SigCheck]) -> Dnskey {
    sigs.iter()
        .filter(|s| s.result.is_verified())
        .find_map(|s| {
            ksks.iter()
                .find(|k| k.key_tag == s.key_tag && k.algorithm == s.algorithm)
        })
        .unwrap_or(&ksks[0])
        .clone()
}

/// Appends `records` to `z`, notes the DNSSEC records in the evidence,
/// and returns how many are of type `qtype` at `name`.
///
/// The owner matters with recursive resolvers: they follow a CNAME or
/// DNAME themselves and put the target's RRset (same type, other owner)
/// in the same answer.
///
/// A DNSKEY is taken only from the answer to the DNSKEY query for its own
/// owner, the RRset the descent authenticates; one in any other answer is
/// dropped, as it would otherwise sign data checked without a key mode.
/// For the same reason a `z` that holds that RRset already, because the
/// walk verified it, keeps it as it is: a second answer to the query,
/// which may differ from the first, adds no DNSKEY, and the records
/// counted are the verified ones.
///
/// An RRSIG is added once: each in `z` is checked.
fn apply_records(
    records: &[ResourceRecord],
    z: &mut Zone,
    name: &str,
    qtype: u16,
    result: &mut ValidationResult,
    memo: &mut Memo,
) -> usize {
    memo.next_answer();
    let held = z.find_rr_set(name, TYPE_RRSIG);
    let mut seen: HashSet<SigRecord> = held.iter().map(sig_record).collect();
    let mut count = match qtype {
        TYPE_DNSKEY => z.find_rr_set(name, TYPE_DNSKEY).len(),
        _ => 0,
    };
    let takes_keys = qtype == TYPE_DNSKEY && count == 0;
    for rr in records {
        if rr.rr_type == TYPE_DNSKEY && !(takes_keys && equal_canonical_names(&rr.label, name)) {
            continue;
        }
        if rr.rr_type == TYPE_RRSIG && !seen.insert(sig_record(rr)) {
            continue;
        }
        z.add_rr(rr.clone());
        let ev = &mut result.evidence;
        let (lists, key) = match rr.rr_type {
            TYPE_DNSKEY => (Some(&mut ev.dnskeys), rr.label.clone()),
            TYPE_DS => (Some(&mut ev.dses), rr.label.clone()),
            TYPE_RRSIG => {
                let covered = rrsig_covered_name(z, rr, qtype);
                (Some(&mut ev.rrsigs), format!("{}/{covered}", rr.label))
            }
            _ => (None, String::new()),
        };
        // A list stands for an RRset, which never holds the same record
        // twice (RFC 2181 §5), but the walk sees the same record more than
        // once: each alias hop walks again from the root, and two answers
        // can carry the same NSEC / NSEC3 and its RRSIG. dnsdata-go UF-011.
        if let Some(lists) = lists {
            let held = (rr.rr_type, key.clone(), rr.value.clone());
            if memo.evidence.insert(held) {
                lists.entry(key).or_default().push(rr.value.clone());
            }
        }
        if rr.rr_type == qtype && equal_canonical_names(&rr.label, name) {
            count += 1;
        }
    }
    count
}

/// Names an RRSIG record by its content: canonical owner, class and value.
/// Two that differ in the TTL are the same one (RFC 2181 §5).
type SigRecord = (String, u16, String);

fn sig_record(rr: &ResourceRecord) -> SigRecord {
    (canonical_name(&rr.label), rr.class, rr.value.clone())
}

/// The type an RRSIG covers, the type part of its evidence key, so that
/// the signatures of one RRset share a key whatever query carried them
/// (dnsdata-go UF-012). An RRSIG whose value does not parse keeps the
/// query type, the key used before.
fn rrsig_covered_name(z: &Zone, rr: &ResourceRecord, qtype: u16) -> String {
    let covered = z
        .handler(rr)
        .and_then(|h| h.as_any().downcast_ref::<Rrsig>().map(|s| s.type_covered));
    rr_type_name(covered.unwrap_or(qtype))
}

/// Every root DNSKEY whose DS digest matches a trust anchor (the SEP flag
/// is a hint only, RFC 4034 §2.1.1). White space may split a digest (RFC
/// 4034 §5.3). An anchor whose digest is empty or not read is left out, and
/// named in the reason when no other one matches: they are written by hand.
/// `Err` holds the Bogus reason.
fn match_ksk_with_anchors(
    root: &Zone,
    anchors: &RootAnchors,
    sigs: &mut SigChecker,
) -> Result<Vec<Dnskey>, String> {
    let anchor_ds = anchors.ds.as_deref().unwrap_or_default();
    if anchor_ds.is_empty() {
        return Err("no trust anchors configured".to_string());
    }
    let mut ds_set = Vec::new();
    let mut unread = String::new();
    for a in anchor_ds {
        match hex_decode(&strip_ascii_whitespace(&a.digest)) {
            Some(digest) if digest.is_empty() => unread.push_str(&format!(
                "; the digest of the anchor with key tag {} is empty",
                a.key_tag
            )),
            Some(digest) => ds_set.push(Ds::new(a.key_tag, a.algorithm, a.digest_type, digest)),
            None => unread.push_str(&format!(
                "; the digest of the anchor with key tag {} is not hexadecimal: \"{}\"",
                a.key_tag, a.digest
            )),
        }
    }
    let ksks = keys_matching_ds(root, ".", &ds_set, sigs);
    if ksks.is_empty() {
        let mismatch = ReasonCode::TrustAnchorMismatch.sentinel_text();
        return Err(mismatch.unwrap_or_default().to_string() + &unread);
    }
    Ok(ksks)
}

/// Whether every DS for `child` in `parent` parses and none has both an
/// algorithm and a digest type implemented here. Such a delegation has no
/// supported authentication path and is treated as if no DS existed:
/// Insecure (RFC 4035 §5.2, RFC 6840 §5.2; UF-017). A DS whose algorithm
/// is implemented keeps the usual DS / DNSKEY checks.
fn ds_set_unusable(parent: &Zone, child: &str) -> bool {
    parent.find_rr_set(child, TYPE_DS).iter().all(|rr| {
        handler_as::<Ds>(parent, rr).is_some_and(|ds| {
            !(supports_algorithm(ds.algorithm) && supports_digest_type(ds.digest_type))
        })
    })
}

/// Why no child key matched a DS.
struct KeyMatchError {
    code: ReasonCode,
    message: String,
}

/// Every DNSKEY of `child` whose DS digest matches a DS in `parent`, those
/// of SHA-1 aside where one of SHA-256 is there ([`without_sha1`]). The SEP
/// flag is not consulted.
fn match_ksk_with_ds(
    zone: &Zone,
    parent: &Zone,
    child: &str,
    sigs: &mut SigChecker,
) -> Result<Vec<Dnskey>, KeyMatchError> {
    let fail = |code: ReasonCode, message: String| Err(KeyMatchError { code, message });
    if zone.find_rr_set(child, TYPE_DNSKEY).is_empty() {
        let text = ReasonCode::NoDnskey.sentinel_text().unwrap_or_default();
        return fail(ReasonCode::NoDnskey, format!("{text} at {child}"));
    }
    let ds_records = parent.find_rr_set(child, TYPE_DS);
    if ds_records.is_empty() {
        let text = ReasonCode::NoDs.sentinel_text().unwrap_or_default();
        return fail(ReasonCode::NoDs, format!("{text} at {child}"));
    }
    let ds_set: Vec<Ds> = ds_records
        .iter()
        .filter_map(|rr| handler_as::<Ds>(parent, rr))
        .collect();
    let ksks = keys_matching_ds(zone, child, &without_sha1(ds_set), sigs);
    if ksks.is_empty() {
        return fail(
            ReasonCode::DsMismatch,
            format!("no DNSKEY at {child} matched a DS in parent"),
        );
    }
    Ok(ksks)
}

/// DS digest types (RFC 4034 §5.1.3, RFC 4509 §5).
const DIGEST_SHA1: u8 = 1;
const DIGEST_SHA256: u8 = 2;

/// `ds_set` without the DS records of digest type SHA-1 when it has one of
/// SHA-256 (RFC 4509 §3), or as it is. One of an algorithm not implemented
/// here does not count: without the others the delegation would be
/// Insecure.
fn without_sha1(ds_set: Vec<Ds>) -> Vec<Ds> {
    let has_sha256 = ds_set
        .iter()
        .any(|ds| ds.digest_type == DIGEST_SHA256 && supports_algorithm(ds.algorithm));
    ds_set
        .into_iter()
        .filter(|ds| !(has_sha256 && ds.digest_type == DIGEST_SHA1))
        .collect()
}

/// The DNSKEYs at `name` in `z` whose key tag, algorithm and digest
/// match one of `ds_set`. Each digest compared counts as a check of `sigs`;
/// past its limit no key matches.
fn keys_matching_ds(z: &Zone, name: &str, ds_set: &[Ds], sigs: &mut SigChecker) -> Vec<Dnskey> {
    let keys: Vec<Dnskey> = z
        .find_rr_set(name, TYPE_DNSKEY)
        .iter()
        .filter_map(|rr| handler_as::<Dnskey>(z, rr))
        .filter(|k| {
            let Ok(data) = k.ds_digest_data() else {
                return false;
            };
            ds_set.iter().any(|ds| {
                ds.key_tag == k.key_tag
                    && ds.algorithm == k.algorithm
                    && sigs.take(1)
                    && matches!(ds.verify_digest(&data), Ok(true))
            })
        })
        .collect();
    if sigs.is_exhausted() {
        return Vec::new();
    }
    keys
}

/// The chain step of `zone_name`: its DNSKEYs from `z` (`None` when the
/// walk did not load them) and its DS records from `parent` (`None` for
/// the root).
fn summarize_zone(
    zone_name: &str,
    z: Option<&Zone>,
    parent: Option<&Zone>,
    ksk: Option<&Dnskey>,
    sigs: Vec<SigCheck>,
) -> ZoneStep {
    let dnskeys = z.map_or_else(Vec::new, |z| {
        z.find_rr_set(zone_name, TYPE_DNSKEY)
            .iter()
            .filter_map(|rr| handler_as::<Dnskey>(z, rr))
            .map(|k| key_summary(&k))
            .collect()
    });
    let ds_digests = parent.map_or_else(Vec::new, |p| {
        p.find_rr_set(zone_name, TYPE_DS)
            .iter()
            .filter_map(|rr| handler_as::<Ds>(p, rr))
            .map(|ds| DsSummary {
                key_tag: ds.key_tag,
                algorithm: ds.algorithm,
                digest_type: ds.digest_type,
            })
            .collect()
    });
    ZoneStep {
        zone: zone_name.to_string(),
        dnskeys,
        ds_digests,
        signed_by: ksk.map(key_summary),
        signatures: sigs,
    }
}

fn key_summary(k: &Dnskey) -> KeySummary {
    KeySummary {
        key_tag: k.key_tag,
        algorithm: k.algorithm,
        sep: k.is_secure_entry_point(),
    }
}

/// The names from the shallowest proper suffix of `qname` down to
/// `qname` itself, without the root: `www.example.com.` gives `com.`,
/// `example.com.`, `www.example.com.`. `qname` is included so the descent
/// sees "no DS at qname" and stops one level above.
pub(super) fn descendant_zones(qname: &str) -> Vec<String> {
    let labels = canonical_labels(qname.trim());
    (0..labels.len())
        .rev()
        .map(|i| format!("{}.", labels[i..].join(".")))
        .collect()
}

/// Fails when `qname` is empty or has no wire form, so that no query is made
/// for it.
fn check_qname(qname: &str) -> Result<(), Error> {
    if qname.is_empty() {
        return Err(Error::InvalidQName("qname is empty".to_string()));
    }
    match domain_name_to_wire(qname.trim()) {
        Ok(_) => Ok(()),
        Err(e) => Err(Error::InvalidQName(e.to_string())),
    }
}

/// The canonical spelling of `s`, without the white space around it.
pub(super) fn normalize_qname(s: &str) -> String {
    canonical_name(s.trim())
}
