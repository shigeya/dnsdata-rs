//! The SOA behind a secure negative answer (dnsdata-go UP-025).

use super::sig_checks::SigChecker;
use super::signed::signed_rdata;
use super::{NegativeSoa, Verifier};
use crate::dnssec::Zone;
use crate::types::TYPE_SOA;
use crate::zone::ResourceRecord;

/// The size of MINIMUM, the last field of SOA RDATA (RFC 1035 §3.3.13).
const SOA_MINIMUM_OCTETS: usize = 4;

impl Verifier {
    /// The SOA at the apex `zone_name` of `z`, as the authority section of
    /// a negative answer carries it (RFC 4035 §3.1.3), when one of its
    /// RRSIGs verifies under the zone's keys. `None` when there is no SOA,
    /// its RDATA does not parse, or no RRSIG over it verifies: the SOA is
    /// not part of the denial proof (RFC 4035 §5.4), so its absence leaves
    /// the verdict as it is.
    pub(super) fn negative_soa(
        &self,
        z: &Zone,
        zone_name: &str,
        checks: &mut SigChecker,
    ) -> Option<NegativeSoa> {
        let rrset = z.find_rr_set(zone_name, TYPE_SOA);
        let rdata = signed_rdata(z, rrset.first()?).ok()?;
        let minimum = u32::from_be_bytes(*rdata.last_chunk::<SOA_MINIMUM_OCTETS>()?);
        if !checks.verifies(z, zone_name, zone_name, TYPE_SOA) {
            return None;
        }
        let sigs = checks.verified(z, zone_name, zone_name, TYPE_SOA);
        let ttl = self.signed_ttl(min_ttl(rrset)?, sigs);
        Some(NegativeSoa {
            zone: zone_name.to_string(),
            ttl,
            minimum,
            negative_ttl: ttl.min(minimum),
        })
    }
}

/// The smallest TTL in `rrset`; `None` when it is empty. The records of
/// one RRset share a TTL (RFC 2181 §5.2); taking the smallest keeps a
/// mismatched set from overstating it.
pub(super) fn min_ttl(rrset: &[ResourceRecord]) -> Option<u32> {
    rrset.iter().map(|rr| rr.ttl).min()
}
