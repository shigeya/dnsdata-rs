//! What a result says about a record.
//!
//! An RRSIG covers the RDATA octets, the owner name in canonical form and
//! the original TTL, not the text and the TTL the record was received
//! with.

use super::Verifier;
use super::sig_checks::VerifiedSig;
use crate::dnssec::{Zone, serial_sub};
use crate::types;
use crate::wire::{
    Builder, canonical_name, canonical_rdata, format_generic_rdata, rdata_to_string,
};
use crate::zone::{self, ResourceRecord};

/// Octets of RDLENGTH in front of the RDATA of a wire body.
const RDLENGTH_OCTETS: usize = 2;

/// The RDATA octets of `rr`, a record of `z`, that an RRSIG over it is
/// checked against; empty when nothing encodes its type.
pub(super) fn signed_rdata(z: &Zone, rr: &ResourceRecord) -> Result<Vec<u8>, zone::Error> {
    Ok(encoded_rdata(z, rr)?.unwrap_or_default())
}

/// [`signed_rdata`] with `None` when nothing encodes the type of `rr`,
/// which is not the same as RDATA of no octets.
pub(super) fn encoded_rdata(z: &Zone, rr: &ResourceRecord) -> Result<Option<Vec<u8>>, zone::Error> {
    let mut b = Builder::new();
    rr.wire_body(z.registry(), &mut b)?;
    let rdata = b.as_bytes().get(RDLENGTH_OCTETS..);
    Ok(rdata.map(|rdata| canonical_rdata(rr.rr_type, rdata).into_owned()))
}

/// The presentation form of `rdata`, the [`signed_rdata`] of `rr`. A value
/// with other text in it, or with a number its field cannot hold, can
/// encode to the same octets.
pub(super) fn signed_value(rr: &ResourceRecord, rdata: &[u8]) -> String {
    let text = rdata_to_string(rdata, rr.rr_type, rdata, 0)
        .unwrap_or_else(|_| format_generic_rdata(rdata));
    match rr.rr_type {
        // Case has a meaning in none of the fields next to the names.
        types::TYPE_NS
        | types::TYPE_CNAME
        | types::TYPE_PTR
        | types::TYPE_DNAME
        | types::TYPE_MX
        | types::TYPE_SOA
        | types::TYPE_SRV
        | types::TYPE_NSEC => spelled_as(text, &rr.value),
        _ => text,
    }
}

/// The name received as `name`, in an owner or a signer field.
pub(super) fn signed_name(name: &str) -> String {
    spelled_as(canonical_name(name), name)
}

/// `received` if it is `signed` but for the case of ASCII letters, which
/// the canonical form of a name does not keep, and `signed` otherwise.
fn spelled_as(signed: String, received: &str) -> String {
    if signed.eq_ignore_ascii_case(received) {
        received.to_string()
    } else {
        signed
    }
}

impl Verifier {
    /// `ttl`, as received, or the longest time one of `sigs`, the
    /// verified ones over the record, lets it be used if that is
    /// shorter: the TTL it was received with itself (UF-071), its original
    /// TTL, and no longer than until it expires (RFC 4035 §5.3.3).
    pub(super) fn signed_ttl(&self, ttl: u32, sigs: &[VerifiedSig]) -> u32 {
        let now = (self.clock)();
        let usable = |s: &VerifiedSig| {
            let left = u32::try_from(serial_sub(s.sig.expire, now)).unwrap_or(0);
            s.ttl.min(s.sig.original_ttl).min(left)
        };
        ttl.min(sigs.iter().map(usable).max().unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnssec::Rrsig;
    use crate::resolver::Response;
    use crate::verifier::ResolverFn;

    const NOW: i64 = 1_000_000;

    /// An RRSIG received with the TTL `ttl`, with this original TTL, that
    /// expires in `left` seconds.
    fn received(ttl: u32, original_ttl: u32, left: i64) -> VerifiedSig {
        let expire = NOW + left;
        let text = format!("A 13 2 {original_ttl} {expire} 0 1 test. AAEC");
        let sig = Rrsig::parse(&text).expect("RRSIG");
        VerifiedSig { ttl, sig }
    }

    fn sig(original_ttl: u32, left: i64) -> VerifiedSig {
        received(86_400, original_ttl, left)
    }

    #[test]
    fn the_signature_usable_longest_bounds_the_ttl() {
        let v = Verifier::builder()
            .resolver(ResolverFn(|_, _| async { Ok(Response::default()) }))
            .clock(|| NOW)
            .build()
            .expect("verifier");
        for (what, sigs, want) in [
            ("original TTL", vec![sig(300, 9000)], 300),
            ("expiry", vec![sig(300, 90)], 90),
            ("received", vec![sig(7200, 9000)], 3600),
            ("TTL of the RRSIG", vec![received(60, 300, 9000)], 60),
            ("longer first", vec![sig(300, 9000), sig(60, 9000)], 300),
            ("longer last", vec![sig(300, 90), sig(200, 9000)], 200),
            ("expired since", vec![sig(300, -1)], 0),
            ("none", vec![], 0),
        ] {
            assert_eq!(v.signed_ttl(3600, &sigs), want, "{what}");
        }
    }
}
