//! The response of one zone to a query.

use std::collections::HashSet;

use super::index::{ZoneIndex, labels, next_closer, normalize, wildcard_of};
use crate::resolver::Response;
use crate::types::{
    RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_CNAME, TYPE_DNAME, TYPE_DS, TYPE_NS, TYPE_NSEC, TYPE_RRSIG,
    TYPE_SOA,
};
use crate::zone::ResourceRecord;

/// Whether `qtype` is CNAME or one of the types that are next to a CNAME
/// (RFC 4035 §2.5): the CNAME does not answer for one that is not there,
/// such as NSEC in an NSEC3 zone.
fn is_at_cname(qtype: u16) -> bool {
    matches!(qtype, TYPE_CNAME | TYPE_NSEC | TYPE_RRSIG)
}

const NOERROR: u8 = RCODE_NOERROR as u8;
const NXDOMAIN: u8 = RCODE_NXDOMAIN as u8;

/// A copy of `rr` owned by `owner`, in presentation form only.
fn copy_as(rr: &ResourceRecord, owner: &str) -> ResourceRecord {
    ResourceRecord::new(owner, rr.ttl, rr.class, rr.rr_type, rr.value.clone())
}

/// A response of copies of `records` (callers cannot alter the
/// authority), duplicates dropped.
fn response<'a>(rcode: u8, records: impl IntoIterator<Item = &'a ResourceRecord>) -> Response {
    let mut seen = HashSet::new();
    let records = records
        .into_iter()
        .filter(|rr| seen.insert((rr.label.clone(), rr.value.clone(), rr.rr_type)))
        .map(|rr| copy_as(rr, &rr.label))
        .collect();
    Response {
        records,
        rcode,
        ..Response::default()
    }
}

impl ZoneIndex {
    /// A NODATA or NXDOMAIN response: the apex SOA and its RRSIGs, then
    /// the denial proof, as the authority section of a signed negative
    /// answer carries them (RFC 4035 §3.1.3).
    fn negative(&self, rcode: u8, proof: Vec<&ResourceRecord>) -> Response {
        response(
            rcode,
            self.with_sigs(&self.apex, TYPE_SOA)
                .into_iter()
                .chain(proof),
        )
    }

    /// The response to (`name`, `qtype`); `name` is normalised and at or
    /// below the apex.
    pub(super) fn answer(&self, name: &str, qtype: u16) -> Response {
        if let Some(cut) = self.cut_above(name)
            && !(qtype == TYPE_DS && name == cut)
        {
            return self.referral(cut);
        }
        if self.owns_records(name) {
            return self.existing(name, qtype);
        }
        if self.exists(name) {
            // Empty non-terminal: NODATA.
            return self.negative(NOERROR, self.no_data_proof(name));
        }
        if let Some(owner) = self.dname_above(name) {
            return self.dname_answer(name, &owner);
        }
        self.missing(name, qtype)
    }

    /// A name below the DNAME at `owner`: the signed DNAME and the CNAME
    /// synthesised from it (RFC 6672 §5.3.1), owned by `name`, unsigned,
    /// with the DNAME's TTL.
    fn dname_answer(&self, name: &str, owner: &str) -> Response {
        let dname = self.with_sigs(owner, TYPE_DNAME);
        let target = normalize(&self.rrset(owner, TYPE_DNAME)[0].value);
        let name_labels = labels(name);
        let mut value: Vec<&str> = name_labels[..name_labels.len() - labels(owner).len()].to_vec();
        value.extend(labels(&target));
        let synthesised = ResourceRecord::new(
            name,
            dname[0].ttl,
            dname[0].class,
            TYPE_CNAME,
            format!("{}.", value.join(".")),
        );
        let mut out = response(NOERROR, dname);
        out.records.push(synthesised);
        out
    }

    /// A name at or below a delegation point: the NS RRset, and the
    /// signed DS RRset or the proof there is none.
    fn referral(&self, cut: &str) -> Response {
        let mut records = self.rrset(cut, TYPE_NS);
        let ds = self.with_sigs(cut, TYPE_DS);
        if ds.is_empty() {
            records.extend(self.no_data_proof(cut));
        } else {
            records.extend(ds);
        }
        response(NOERROR, records)
    }

    /// A name that owns records: the RRset, a CNAME to follow, or NODATA.
    fn existing(&self, name: &str, qtype: u16) -> Response {
        let rs = self.with_sigs(name, qtype);
        if !rs.is_empty() {
            return response(NOERROR, rs);
        }
        if !is_at_cname(qtype) {
            let cname = self.with_sigs(name, TYPE_CNAME);
            if !cname.is_empty() {
                return response(NOERROR, cname);
            }
        }
        self.negative(NOERROR, self.no_data_proof(name))
    }

    /// A name that does not exist: wildcard synthesis when
    /// `*.<closest encloser>` exists (RFC 4035 §3.1.3.3), NODATA when that
    /// is an empty non-terminal (RFC 4592 §2.2.2), NXDOMAIN otherwise. A
    /// wildcard CNAME is synthesised for a query of any type (RFC 4592
    /// §3.3.3) that is not at the CNAME itself.
    fn missing(&self, name: &str, qtype: u16) -> Response {
        let ce = self.closest_encloser(name);
        let wildcard = wildcard_of(&ce);
        if !self.exists(&wildcard) {
            return self.negative(NXDOMAIN, self.nx_domain_proof(name, &ce));
        }
        let proof = self.next_closer_proof(name, &ce);
        let mut rs = self.with_sigs(&wildcard, qtype);
        if rs.is_empty() && !is_at_cname(qtype) {
            rs = self.with_sigs(&wildcard, TYPE_CNAME);
        }
        if rs.is_empty() {
            // Wildcard NODATA (RFC 5155 §7.2.5 for NSEC3).
            let mut records = self.encloser_proof(&ce);
            records.extend(proof);
            records.extend(self.no_data_proof(&wildcard));
            return self.negative(NOERROR, records);
        }
        let synthesised: Vec<ResourceRecord> = rs.iter().map(|rr| copy_as(rr, name)).collect();
        response(NOERROR, synthesised.iter().chain(proof))
    }

    /// The proof that `name` has no RRset of the asked type: the NSEC at
    /// `name`, or for an empty non-terminal the NSEC covering it; the
    /// NSEC3 matching `name` (RFC 5155 §7.2.3), or without one (opt-out)
    /// the closest provable encloser proof (§7.2.4).
    fn no_data_proof(&self, name: &str) -> Vec<&ResourceRecord> {
        let Some(chain) = &self.nsec3 else {
            let nsec = self.with_sigs(name, TYPE_NSEC);
            return if nsec.is_empty() {
                self.covering_nsec(name)
            } else {
                nsec
            };
        };
        match chain.matching(name) {
            Some(owner) => self.nsec3_at(Some(owner)),
            None => self.closest_encloser_proof(name).0,
        }
    }

    /// The proof that `name` does not exist and that no wildcard at its
    /// closest encloser `ce` does: NSECs covering both, or the closest
    /// encloser proof and the NSEC3 covering the wildcard (RFC 5155
    /// §7.2.2).
    fn nx_domain_proof(&self, name: &str, ce: &str) -> Vec<&ResourceRecord> {
        let Some(chain) = &self.nsec3 else {
            let mut proof = self.covering_nsec(name);
            proof.extend(self.covering_nsec(&wildcard_of(ce)));
            return proof;
        };
        let (mut proof, provable) = self.closest_encloser_proof(name);
        proof.extend(self.nsec3_at(chain.covering(&wildcard_of(&provable))));
        proof
    }

    /// The proof that the next closer name of `name` below its closest
    /// encloser `ce` does not exist, as a wildcard answer needs
    /// (RFC 4035 §3.1.3.3, RFC 5155 §7.2.6).
    fn next_closer_proof(&self, name: &str, ce: &str) -> Vec<&ResourceRecord> {
        let target = next_closer(name, ce);
        match &self.nsec3 {
            None => self.covering_nsec(&target),
            Some(chain) => self.nsec3_at(chain.covering(&target)),
        }
    }

    /// The NSEC3 matching the closest encloser `ce`, which NSEC3 wildcard
    /// NODATA adds (RFC 5155 §7.2.5); NSEC needs none.
    fn encloser_proof(&self, ce: &str) -> Vec<&ResourceRecord> {
        match &self.nsec3 {
            None => Vec::new(),
            Some(chain) => self.nsec3_at(chain.matching(ce)),
        }
    }
}
