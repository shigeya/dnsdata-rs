//! The SOA behind a secure negative answer (dnsdata-go UP-025).

use super::NegativeSoa;
use super::negative::verifies;
use crate::dnssec::Zone;
use crate::types::TYPE_SOA;
use crate::zone::ResourceRecord;

/// The index of MINIMUM among the seven SOA RDATA fields in presentation
/// form (MNAME RNAME SERIAL REFRESH RETRY EXPIRE MINIMUM; RFC 1035
/// §3.3.13).
const SOA_MINIMUM_FIELD: usize = 6;

/// The number of SOA RDATA fields in presentation form.
const SOA_FIELD_COUNT: usize = 7;

/// The SOA at the apex `zone_name` of `z`, as the authority section of a
/// negative answer carries it (RFC 4035 §3.1.3), when one of its RRSIGs
/// verifies under the zone's keys. `None` when there is no SOA, its RDATA
/// does not parse, or no RRSIG over it verifies: the SOA is not part of
/// the denial proof (RFC 4035 §5.4), so its absence leaves the verdict as
/// it is.
pub(super) fn negative_soa(z: &Zone, zone_name: &str) -> Option<NegativeSoa> {
    let rrset = z.find_rr_set(zone_name, TYPE_SOA);
    let minimum = soa_minimum(&rrset.first()?.value)?;
    if !verifies(z, zone_name, zone_name, TYPE_SOA) {
        return None;
    }
    let ttl = min_ttl(rrset)?;
    Some(NegativeSoa {
        zone: zone_name.to_string(),
        ttl,
        minimum,
        negative_ttl: ttl.min(minimum),
    })
}

/// The MINIMUM field of SOA RDATA in presentation form: decimal digits
/// only, as Go's `strconv.ParseUint` takes them (`u32::from_str` would
/// also take a leading `+`).
fn soa_minimum(value: &str) -> Option<u32> {
    let fields: Vec<&str> = value.split_whitespace().collect();
    if fields.len() < SOA_FIELD_COUNT {
        return None;
    }
    let field = fields[SOA_MINIMUM_FIELD];
    if !field.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    field.parse().ok()
}

/// The smallest TTL in `rrset`; `None` when it is empty. The records of
/// one RRset share a TTL (RFC 2181 §5.2); taking the smallest keeps a
/// mismatched set from overstating it.
pub(super) fn min_ttl(rrset: &[ResourceRecord]) -> Option<u32> {
    rrset.iter().map(|rr| rr.ttl).min()
}

#[cfg(test)]
mod tests {
    use super::soa_minimum;

    #[test]
    fn soa_minimum_reads_the_seventh_field() {
        assert_eq!(
            soa_minimum("ns1.example. host.example. 1 7200 3600 1209600 300"),
            Some(300)
        );
        assert_eq!(soa_minimum("ns1.example. host.example. 1 7200 3600"), None);
        assert_eq!(
            soa_minimum("ns1.example. host.example. 1 7200 3600 1209600 x"),
            None
        );
        assert_eq!(
            soa_minimum("ns1.example. host.example. 1 7200 3600 1209600 4294967296"),
            None
        );
        assert_eq!(
            soa_minimum("ns1.example. host.example. 1 7200 3600 1209600 +300"),
            None
        );
    }
}
