//! What a result says about a record.
//!
//! An RRSIG covers the RDATA octets, the owner name in canonical form and
//! the original TTL, not the text and the TTL the record was received
//! with.

use super::Verifier;
use crate::dnssec::{KeyVerifyMode, Rrsig, Zone};
use crate::types;
use crate::wire::{Builder, canonical_name, format_generic_rdata, rdata_to_string};
use crate::zone::{self, ResourceRecord};

/// Octets of RDLENGTH in front of the RDATA of a wire body.
const RDLENGTH_OCTETS: usize = 2;

/// The RDATA octets of `rr`, a record of `z`, that an RRSIG over it is
/// checked against; empty when nothing encodes its type.
pub(super) fn signed_rdata(z: &Zone, rr: &ResourceRecord) -> Result<Vec<u8>, zone::Error> {
    let mut b = Builder::new();
    rr.wire_body(z.registry(), &mut b)?;
    let rdata = b.as_bytes().get(RDLENGTH_OCTETS..);
    Ok(rdata.unwrap_or_default().to_vec())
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

/// The RRSIGs over the (`owner`, `rr_type`) RRset of `z`, the zone named
/// `zone_name`, that `zone_name` made and that verify.
pub(super) fn verified_sigs(z: &Zone, zone_name: &str, owner: &str, rr_type: u16) -> Vec<Rrsig> {
    z.find_rrsigs(owner, rr_type, Some(zone_name))
        .into_iter()
        .filter(|sig| {
            let check = z.verify_rrsig(owner, rr_type, sig, KeyVerifyMode::None);
            matches!(check, Ok(true))
        })
        .collect()
}

impl Verifier {
    /// `ttl`, as received, or the longest time one of `sigs`, the
    /// [`verified_sigs`] of the record, lets it be used if that is
    /// shorter: its original TTL, and no longer than until it expires
    /// (RFC 4035 §5.3.3).
    pub(super) fn signed_ttl(&self, ttl: u32, sigs: &[Rrsig]) -> u32 {
        let now = (self.clock)();
        let usable = |sig: &Rrsig| {
            let left = u32::try_from(sig.expire.saturating_sub(now).max(0)).unwrap_or(u32::MAX);
            sig.original_ttl.min(left)
        };
        ttl.min(sigs.iter().map(usable).max().unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::Response;
    use crate::verifier::ResolverFn;

    const NOW: i64 = 1_000_000;

    /// An RRSIG with this original TTL that expires in `left` seconds.
    fn sig(original_ttl: u32, left: i64) -> Rrsig {
        let expire = NOW + left;
        Rrsig::parse(&format!("A 13 2 {original_ttl} {expire} 0 1 test. AAEC")).expect("RRSIG")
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
            ("longer first", vec![sig(300, 9000), sig(60, 9000)], 300),
            ("longer last", vec![sig(300, 90), sig(200, 9000)], 200),
            ("expired since", vec![sig(300, -1)], 0),
            ("none", vec![], 0),
        ] {
            assert_eq!(v.signed_ttl(3600, &sigs), want, "{what}");
        }
    }
}
