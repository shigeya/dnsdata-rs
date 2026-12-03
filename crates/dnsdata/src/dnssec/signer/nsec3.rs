//! The NSEC3 chain (RFC 5155).

use std::collections::HashMap;

use super::nsec::{ZoneView, is_at_or_below, labels_of, nsec_ttl, same_name, type_names};
use super::{Error, registry, signer_err};
use crate::codec::{base32hex, hex_upper};
use crate::dnssec::{NSEC3_HASH_SHA1, compute_nsec3_hash};
use crate::types::{CLASS_IN, TYPE_DS, TYPE_NSEC3, TYPE_NSEC3PARAM, TYPE_RRSIG};
use crate::zone::text::go_to_lower;
use crate::zone::{ResourceRecord, Zone};

/// The opt-out flag (RFC 5155 §3.1.2.1).
const FLAG_OPT_OUT: u8 = 0x01;
/// The longest salt the one-octet length field allows.
const MAX_SALT_LEN: usize = 255;
/// The presentation form of an empty salt.
const NO_SALT: &str = "-";

/// Selects an NSEC3 chain (RFC 5155) in place of NSEC. The default is
/// the RFC 9276 §3.1 recommendation: no additional iterations, no salt,
/// no opt-out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Nsec3Options {
    /// Additional hash iterations.
    pub iterations: u16,
    /// The salt.
    pub salt: Vec<u8>,
    /// Leaves unsigned delegations out of the chain and sets the opt-out
    /// flag on every NSEC3 (RFC 5155 §6).
    pub opt_out: bool,
}

/// The NSEC3 chain for the zone at `apex` (RFC 5155 §7.1) followed by the
/// NSEC3PARAM for the apex. Each authoritative owner name and each empty
/// non-terminal above one gets an NSEC3, owned by the base32hex hash of
/// the name under `apex` and linked in hash order, the last back to the
/// first. The bitmap lists the types at the name (at a delegation point
/// only NS and DS), RRSIG where the name has a signed RRset, and
/// NSEC3PARAM at the apex; an empty non-terminal's is empty. With
/// `params.opt_out`, delegations without DS (and empty non-terminals only
/// above them) are left out. Names below a delegation (glue) get none,
/// and existing RRSIG / NSEC / NSEC3 / NSEC3PARAM records in `z` are
/// ignored.
///
/// `ttl` 0 uses min(SOA TTL, SOA MINIMUM) (RFC 9077), or 3600 without an
/// SOA at the apex; the NSEC3PARAM gets the same TTL.
pub fn build_nsec3(
    z: &Zone,
    apex: &str,
    ttl: u32,
    params: &Nsec3Options,
) -> Result<Vec<ResourceRecord>, Error> {
    if params.salt.len() > MAX_SALT_LEN {
        return Err(signer_err(format!(
            "NSEC3 salt of {} octets",
            params.salt.len()
        )));
    }
    let v = ZoneView::new(z, apex, &registry())?;
    let ttl = if ttl == 0 { nsec_ttl(z, apex) } else { ttl };
    let links = hash_names(v.nsec3_names(params.opt_out), params)?;
    let salt = if params.salt.is_empty() {
        NO_SALT.to_owned()
    } else {
        hex_upper(&params.salt)
    };
    let flags = if params.opt_out { FLAG_OPT_OUT } else { 0 };
    let mut out = Vec::with_capacity(links.len() + 1);
    for (i, link) in links.iter().enumerate() {
        let next = &links[(i + 1) % links.len()].hash;
        let value = format!(
            "{NSEC3_HASH_SHA1} {flags} {} {salt} {} {}",
            params.iterations,
            base32hex(next),
            link.bitmap
        );
        out.push(ResourceRecord::new(
            nsec3_owner(&link.hash, apex),
            ttl,
            CLASS_IN,
            TYPE_NSEC3,
            value.trim(),
        ));
    }
    out.push(ResourceRecord::new(
        apex,
        ttl,
        CLASS_IN,
        TYPE_NSEC3PARAM,
        format!("{NSEC3_HASH_SHA1} 0 {} {salt}", params.iterations),
    ));
    Ok(out)
}

/// One name of the chain: its hash and its bitmap text.
struct Link {
    hash: Vec<u8>,
    bitmap: String,
}

/// Hashes every name and returns the links in hash order.
fn hash_names(names: HashMap<String, String>, params: &Nsec3Options) -> Result<Vec<Link>, Error> {
    let mut links = names
        .into_iter()
        .map(|(name, bitmap)| {
            compute_nsec3_hash(&name, NSEC3_HASH_SHA1, params.iterations, &params.salt)
                .map(|hash| Link { hash, bitmap })
                .map_err(|e| signer_err(format!("NSEC3 hash of {name}: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    links.sort_by(|a, b| a.hash.cmp(&b.hash));
    if links.windows(2).any(|w| w[0].hash == w[1].hash) {
        return Err(signer_err("NSEC3 hash collision; use another salt"));
    }
    Ok(links)
}

fn nsec3_owner(hash: &[u8], apex: &str) -> String {
    let label = base32hex(hash);
    if apex == "." {
        format!("{label}.")
    } else {
        format!("{label}.{apex}")
    }
}

impl ZoneView {
    /// The lower-cased names that get an NSEC3, each with its bitmap
    /// text.
    fn nsec3_names(&self, opt_out: bool) -> HashMap<String, String> {
        let mut names = HashMap::new();
        for owner in &self.owners {
            if self.is_occluded(owner) || (opt_out && !self.is_signed(owner)) {
                continue;
            }
            names.insert(go_to_lower(owner), self.nsec3_bitmap_text(owner));
            let mut n = parent_name(owner);
            while !same_name(&n, &self.apex) && is_at_or_below(&n, &self.apex) {
                if !self.types.contains_key(&n) {
                    names.insert(n.clone(), String::new());
                }
                n = parent_name(&n);
            }
        }
        names
    }

    /// The types for `owner`'s NSEC3 in presentation form.
    fn nsec3_bitmap_text(&self, owner: &str) -> String {
        let mut present = self.chain_types(owner);
        if self.is_signed(owner) {
            present.push(TYPE_RRSIG);
        }
        if same_name(owner, &self.apex) {
            present.push(TYPE_NSEC3PARAM);
        }
        type_names(present)
    }

    /// Whether `owner` has a signed RRset: any authoritative name does, a
    /// delegation point only with DS.
    pub(super) fn is_signed(&self, owner: &str) -> bool {
        !self.is_cut(owner) || self.types_at(owner).contains(&TYPE_DS)
    }
}

/// `name` one label shorter, lower-cased; the root is its own parent.
fn parent_name(name: &str) -> String {
    let labels = labels_of(name);
    if labels.len() <= 1 {
        return ".".to_owned();
    }
    format!("{}.", labels[1..].join("."))
}
