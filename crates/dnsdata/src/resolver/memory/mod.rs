//! An in-memory authoritative server for a set of (signed) zones, usable
//! as a [`crate::verifier::Resolver`] (dnsdata-go `resolver/memory`).
//!
//! It answers the queries a validating resolver makes — answers with
//! their RRSIGs, DNSKEY at each apex, DS from the parent side of a zone
//! cut, referrals for delegations it does not hold, NODATA and NXDOMAIN
//! with their NSEC or NSEC3 proofs (RFC 5155 §7.2, opt-out included),
//! CNAME, DNAME and wildcard synthesis — without any network. Together
//! with signed zones and their trust anchors it lets a whole hierarchy,
//! including a private root, be validated in a test.
//!
//! An [`Authority`] is immutable once built and safe to share between
//! threads; every response carries fresh copies of the records.

mod answer;
mod index;
mod nsec3;

use std::collections::HashMap;
use std::fmt;
use std::future::ready;

use self::index::{ZoneIndex, is_at_or_below, labels, normalize};
use crate::resolver::Response;
use crate::types::{RCODE_REFUSED, TYPE_DS};
use crate::verifier::{QueryFuture, Resolver};
use crate::zone::{ResourceRecord, Zone};

const REFUSED: u8 = RCODE_REFUSED as u8;

/// An invalid [`AuthorityBuilder`] configuration (dnsdata-go
/// `ErrConfig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "memory authority: configuration: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

/// Answers queries from the zones it was built with.
pub struct Authority {
    zones: Vec<ZoneIndex>,
    faults: HashMap<(String, u16), u8>,
}

impl fmt::Debug for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let apexes: Vec<&str> = self.zones.iter().map(|z| z.apex.as_str()).collect();
        f.debug_struct("Authority")
            .field("zones", &apexes)
            .field("faults", &self.faults)
            .finish()
    }
}

/// Builds an [`Authority`]; dnsdata-go's `With*` options are its methods.
#[derive(Debug, Default)]
pub struct AuthorityBuilder {
    zones: Vec<(String, Vec<ResourceRecord>)>,
    faults: HashMap<(String, u16), u8>,
}

impl AuthorityBuilder {
    /// Serves `z` as the zone at `apex`. Every record of `z` must be at
    /// or below `apex`. The records are copied now; later changes to `z`
    /// are not seen.
    pub fn zone(mut self, apex: &str, z: &Zone) -> Self {
        self.zones
            .push((apex.to_string(), z.all_records().cloned().collect()));
        self
    }

    /// Answers (`name`, `qtype`) with `rcode` and no records, for
    /// negative tests (for example SERVFAIL = 2).
    pub fn fault(mut self, name: &str, qtype: u16, rcode: u8) -> Self {
        self.faults.insert((normalize(name), qtype), rcode);
        self
    }

    /// The authority. At least one zone is required; apexes must be fully
    /// qualified and distinct.
    pub fn build(self) -> Result<Authority, ConfigError> {
        if self.zones.is_empty() {
            return Err(ConfigError("no zones".to_string()));
        }
        let mut zones: Vec<ZoneIndex> = Vec::with_capacity(self.zones.len());
        for (apex, records) in self.zones {
            if !apex.ends_with('.') {
                return Err(ConfigError(format!(
                    "zone {apex:?} needs a fully qualified apex and a zone"
                )));
            }
            let apex = normalize(&apex);
            if zones.iter().any(|z| z.apex == apex) {
                return Err(ConfigError(format!("zone {apex} given twice")));
            }
            zones.push(ZoneIndex::new(apex, records)?);
        }
        Ok(Authority {
            zones,
            faults: self.faults,
        })
    }
}

impl Authority {
    /// A builder.
    pub fn builder() -> AuthorityBuilder {
        AuthorityBuilder::default()
    }

    /// The response to (`name`, `qtype`). The name is matched
    /// case-insensitively; a trailing dot is optional. A name outside
    /// every zone is answered with REFUSED.
    pub fn respond(&self, name: &str, qtype: u16) -> Response {
        let name = normalize(name);
        if let Some(rcode) = self.faults.get(&(name.clone(), qtype)) {
            return Response {
                rcode: *rcode,
                ..Response::default()
            };
        }
        match self.zone_for(&name, qtype) {
            Some(idx) => idx.answer(&name, qtype),
            None => Response {
                rcode: REFUSED,
                ..Response::default()
            },
        }
    }

    /// The deepest zone containing `name`. A DS query for a zone's apex
    /// is answered from the parent side of the cut instead.
    fn zone_for(&self, name: &str, qtype: u16) -> Option<&ZoneIndex> {
        let mut best: Option<&ZoneIndex> = None;
        for idx in &self.zones {
            if !is_at_or_below(name, &idx.apex) {
                continue;
            }
            if qtype == TYPE_DS && name == idx.apex && name != "." {
                continue;
            }
            if best.is_none_or(|b| labels(&idx.apex).len() > labels(&b.apex).len()) {
                best = Some(idx);
            }
        }
        best
    }
}

impl Resolver for Authority {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        Box::pin(ready(Ok(self.respond(name, qtype))))
    }
}
