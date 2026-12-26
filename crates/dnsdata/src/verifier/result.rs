//! The result of a validation and its JSON form.
//!
//! The JSON is byte for byte what dnsdata-go's `encoding/json` writes for
//! its `verifier.Result`: the same field names and order, the same
//! omitted fields, `null` where Go has a nil slice, times in RFC 3339
//! (UTC), RDATA in base64, and `<`, `>`, `&` escaped.

use std::collections::BTreeMap;

use serde::{Serialize, Serializer};

use super::{ReasonCode, Verdict};
use crate::codec::{base64_std, go_html_escape, rfc3339_utc};
use crate::dnssec::SigStatus;

/// The outcome of [`super::Verifier::validate`] (dnsdata-go `Result`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidationResult {
    /// The classification of the query.
    pub verdict: Verdict,

    /// Each zone visited from the root down, with the keys, DS digests
    /// and signatures checked at each.
    #[serde(serialize_with = "null_if_empty")]
    pub chain: Vec<ZoneStep>,

    /// The zone where the secure chain broke into an insecure delegation,
    /// or, when a denial or the proof of a wildcard answer rests on an
    /// Opt-Out span, the next closer name in that span, where an unsigned
    /// delegation may be ([`ReasonCode::OptOut`]). Empty unless Insecure.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub insecure_at: String,

    /// Which NSEC / NSEC3 record proved the insecure delegation. Empty
    /// unless Insecure.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub insecure_reason: String,

    /// Which NSEC / NSEC3 record(s) proved a SecureNoData or
    /// SecureNxDomain verdict. Empty otherwise.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub negative_reason: String,

    /// For a SecureNoData or SecureNxDomain verdict, the SOA the negative
    /// answer carried, from the zone that gave it (after aliases, the
    /// terminal zone), with the negative-caching TTL it implies (RFC 2308
    /// §5). `None` unless one of its RRSIGs verified, which leaves the
    /// verdict unchanged (the SOA is not part of the denial proof); always
    /// `None` for other verdicts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negative_soa: Option<NegativeSoa>,

    /// The zone where validation failed. Empty unless Bogus.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bogus_at: String,

    /// Why validation failed (e.g. "DS digest mismatch"). Empty unless
    /// Bogus.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bogus_reason: String,

    /// The machine-readable cause of a failing verdict: set for Bogus and
    /// Insecure, and on the Indeterminate result returned with the error
    /// when every signature used an unsupported algorithm.
    /// [`ValidationResult::err`] turns it into an [`super::Error`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<ReasonCode>,

    /// The raw records that drove the verdict.
    pub evidence: Evidence,

    /// Every CNAME / DNAME hop followed before the terminal name.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<AliasStep>,

    /// Set when the terminal positive answer was synthesised from a
    /// wildcard (RFC 4035 §5.3.4); the verdict stays Secure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wildcard: Option<WildcardInfo>,

    /// The RRset that was validated, set only when the verdict is
    /// Secure: after aliases, the terminal RRset; for a wildcard answer,
    /// the synthesised RRset at the query name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<Answer>,
}

impl ValidationResult {
    /// The JSON dnsdata-go's `json.Marshal` writes for the same result.
    pub fn to_json(&self) -> String {
        go_html_escape(&serde_json::to_string(self).unwrap_or_default())
    }

    /// The JSON dnsdata-go's `json.MarshalIndent(res, "", "  ")` writes.
    pub fn to_json_pretty(&self) -> String {
        go_html_escape(&serde_json::to_string_pretty(self).unwrap_or_default())
    }
}

/// A validated RRset with the signatures that verified it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Answer {
    /// The owner name.
    pub name: String,
    /// The type code.
    #[serde(rename = "type")]
    pub rr_type: u16,
    /// The records.
    pub records: Vec<AnswerRecord>,
    /// The RRSIGs over the RRset that verify.
    #[serde(serialize_with = "null_if_empty")]
    pub signatures: Vec<AnswerSignature>,
}

/// One record of a validated RRset. `rdata` is the RDATA octets the
/// signature covered (base64 in JSON) and `value` their presentation form
/// (RFC 3597 `\#` for types the library does not decode); other text a
/// value was received with is not part of it. The letter case received is
/// kept for NS, CNAME, PTR, DNAME, MX, SOA, SRV and NSEC only, whose RDATA
/// is names and fields without a case of their own. `ttl` is the one
/// received, but not above the signed original TTL nor the time until the
/// signature expires (RFC 4035 §5.3.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AnswerRecord {
    /// The owner name.
    pub name: String,
    /// The TTL.
    pub ttl: u32,
    /// The class code.
    pub class: u16,
    /// The type code.
    #[serde(rename = "type")]
    pub rr_type: u16,
    /// The RDATA in presentation form.
    pub value: String,
    /// The RDATA octets.
    #[serde(serialize_with = "as_base64")]
    pub rdata: Vec<u8>,
}

/// An RRSIG over the answer that verified at the verifier's clock.
/// Times are Unix seconds (RFC 3339 UTC in JSON).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnswerSignature {
    /// The key tag.
    pub key_tag: u16,
    /// The algorithm.
    pub algorithm: u8,
    /// The signer's name.
    pub signer: String,
    /// The RRSIG's label count.
    pub labels: u8,
    /// The inception.
    #[serde(serialize_with = "as_rfc3339")]
    pub inception: i64,
    /// The expiration.
    #[serde(serialize_with = "as_rfc3339")]
    pub expiration: i64,
}

/// The signature-verified SOA behind a secure negative answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NegativeSoa {
    /// The SOA owner: the apex of the zone that gave the negative answer.
    pub zone: String,
    /// The SOA record's TTL, bounded as [`AnswerRecord::ttl`] is.
    pub ttl: u32,
    /// The SOA's MINIMUM field.
    pub minimum: u32,
    /// The smaller of `ttl` and `minimum`: how long the negative answer
    /// may be cached (RFC 2308 §5).
    pub negative_ttl: u32,
}

/// A wildcard-synthesised positive answer: the reconstructed wildcard
/// owner (`source`, e.g. `*.example.com.`), the closest encloser, the
/// next-closer name whose non-existence was proven, and the proof.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WildcardInfo {
    /// The wildcard owner used for the digest.
    pub source: String,
    /// The deepest existing ancestor of the query name.
    pub closest_encloser: String,
    /// The closest encloser's child on the query name's path.
    pub next_closer: String,
    /// The NSEC / NSEC3 record that proved the next closer absent.
    pub proof_reason: String,
}

/// The kind of an alias hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AliasType {
    /// A CNAME at the queried name.
    Cname,
    /// A DNAME at an ancestor of the queried name.
    Dname,
}

/// One CNAME or DNAME hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AliasStep {
    /// `"cname"` or `"dname"`.
    #[serde(rename = "type")]
    pub alias_type: AliasType,
    /// The owner of the signed alias record: the CNAME owner (the name
    /// queried in this hop) or the DNAME owner (an ancestor of it).
    pub from: String,
    /// The name the walk continues with.
    pub target: String,
    /// The zone that signed the alias record.
    pub zone: String,
    /// The TTL of the signed CNAME or DNAME record (the smallest, should
    /// the RRset hold several), bounded as [`AnswerRecord::ttl`] is. For a
    /// DNAME hop it is the DNAME's, not that of the CNAME synthesised from
    /// it.
    pub ttl: u32,
    /// This hop's own verdict.
    pub verdict: Verdict,
    /// Set when this hop's CNAME or DNAME record was synthesised from a
    /// wildcard (RFC 4592 §3.3.3), detected and proven as for
    /// [`ValidationResult::wildcard`], which describes only the terminal
    /// answer. A synthesised alias record whose next closer name is not
    /// proven absent makes the hop Bogus
    /// ([`super::ReasonCode::WildcardProofMissing`]) and is not followed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wildcard: Option<WildcardInfo>,
}

/// One zone on the chain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneStep {
    /// The zone name with the trailing dot (e.g. `com.`).
    pub zone: String,
    /// Every DNSKEY seen in the zone, in zone order.
    #[serde(rename = "dnskeys", skip_serializing_if = "Vec::is_empty")]
    pub dnskeys: Vec<KeySummary>,
    /// Every DS that authorised the descent into the zone; empty for the
    /// root.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ds_digests: Vec<DsSummary>,
    /// The KSK that verified the zone's DNSKEY RRset; `None` when
    /// validation did not reach this step, including at the zone where a
    /// Bogus chain failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_by: Option<KeySummary>,
    /// Every RRSIG checked for the zone, in order: the DS RRset of the
    /// descent (signed by the parent; none for the root), the DNSKEY
    /// RRset, then the positive RRsets verified in the zone (answer,
    /// CNAME, DNAME). NSEC / NSEC3 of denial proofs are not listed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<SigCheck>,
}

/// The outcome of checking one RRSIG; `result` is the
/// [`SigStatus`] string. Times are Unix seconds (RFC 3339 UTC in JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SigCheck {
    /// The covered RRset's owner.
    pub name: String,
    /// The RRSIG's type covered.
    pub rr_type: u16,
    /// The key tag.
    pub key_tag: u16,
    /// The algorithm.
    pub algorithm: u8,
    /// The signer's name.
    pub signer: String,
    /// The inception.
    #[serde(serialize_with = "as_rfc3339")]
    pub inception: i64,
    /// The expiration.
    #[serde(serialize_with = "as_rfc3339")]
    pub expiration: i64,
    /// The outcome.
    #[serde(serialize_with = "as_status")]
    pub result: SigStatus,
}

/// A DNSKEY without its key bytes (those are in [`Evidence`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeySummary {
    /// The key tag.
    pub key_tag: u16,
    /// The algorithm.
    pub algorithm: u8,
    /// The SEP flag.
    pub sep: bool,
}

/// A DS record without its digest (that is in [`Evidence`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DsSummary {
    /// The key tag.
    pub key_tag: u16,
    /// The algorithm.
    pub algorithm: u8,
    /// The digest type.
    pub digest_type: u8,
}

/// The presentation-form values of the records used during validation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Evidence {
    /// Zone name → DNSKEY values.
    #[serde(rename = "dnskeys", skip_serializing_if = "BTreeMap::is_empty")]
    pub dnskeys: BTreeMap<String, Vec<String>>,
    /// Zone name → DS values.
    #[serde(rename = "dses", skip_serializing_if = "BTreeMap::is_empty")]
    pub dses: BTreeMap<String, Vec<String>>,
    /// `"<name>/<type mnemonic>"` → RRSIG values, where the type is the
    /// one the RRSIG covers (its first field; dnsdata-go UF-012).
    #[serde(rename = "rrsigs", skip_serializing_if = "BTreeMap::is_empty")]
    pub rrsigs: BTreeMap<String, Vec<String>>,
}

fn null_if_empty<S: Serializer, T: Serialize>(v: &[T], s: S) -> Result<S::Ok, S::Error> {
    if v.is_empty() {
        s.serialize_none()
    } else {
        v.serialize(s)
    }
}

fn as_base64<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&base64_std(v))
}

fn as_rfc3339<S: Serializer>(secs: &i64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&rfc3339_utc(*secs))
}

fn as_status<S: Serializer>(st: &SigStatus, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(st.as_str())
}
