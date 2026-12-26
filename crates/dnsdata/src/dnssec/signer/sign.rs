//! Whole-zone signing.

use std::collections::{HashMap, HashSet};

use super::key::Key;
use super::nsec::{
    DEFAULT_TTL, ZoneView, build_nsec, is_at_or_below, is_generated_type, same_name, soa_at,
};
use super::nsec3::{Nsec3Options, build_nsec3};
use super::{Error, registry, signer_err};
use crate::dnssec::canon::rrsig_label_count;
use crate::dnssec::{self, Rrsig};
use crate::types::{
    CLASS_IN, TYPE_DNSKEY, TYPE_DS, TYPE_NSEC, TYPE_NSEC3, TYPE_NSEC3PARAM, TYPE_RRSIG,
    rr_type_name,
};
use crate::wire::{canonical_name, is_fully_qualified};
use crate::zone::{ResourceRecord, Zone};

/// Controls [`sign_zone`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// The start of every RRSIG's validity, Unix seconds. Required; the
    /// signer never reads the clock, so windows in the past or the future
    /// can be produced on purpose.
    pub inception: Option<i64>,
    /// The end of every RRSIG's validity, Unix seconds. Required.
    pub expiration: Option<i64>,
    /// The TTL of the DNSKEY records added at the apex; 0 uses the SOA
    /// TTL, or 3600 without an SOA.
    pub dnskey_ttl: u32,
    /// Passed to [`super::build_nsec`] or [`super::build_nsec3`]; 0
    /// derives it from the SOA.
    pub nsec_ttl: u32,
    /// When set, makes the denial chain NSEC3 ([`super::build_nsec3`])
    /// with these parameters instead of NSEC. `Nsec3Options::default()`
    /// is RFC 9276.
    pub nsec3: Option<Nsec3Options>,
}

impl Options {
    /// Options with the validity window `inception..=expiration` (Unix
    /// seconds) and every other field at its default.
    pub fn new(inception: i64, expiration: i64) -> Self {
        Self {
            inception: Some(inception),
            expiration: Some(expiration),
            ..Self::default()
        }
    }
}

/// The validity window of the signatures.
#[derive(Clone, Copy)]
struct Window {
    inception: i64,
    expiration: i64,
}

/// A signed copy of `z`, whose records must all be at or below `apex`.
/// The input is not modified.
///
/// The copy gets the keys' DNSKEY records at the apex (added to any
/// DNSKEY already there), an NSEC chain ([`super::build_nsec`]) or with
/// `opts.nsec3` an NSEC3 chain and NSEC3PARAM ([`super::build_nsec3`]),
/// and an RRSIG over every authoritative RRset: at a delegation point
/// only DS and NSEC are signed, every NSEC3 is, and glue below a
/// delegation is not signed. With both KSKs (SEP flag) and ZSKs among
/// `keys`, the KSKs sign the DNSKEY RRset and the ZSKs sign everything
/// else; otherwise every key signs every RRset (combined signing keys).
/// RRSIG / NSEC / NSEC3 / NSEC3PARAM records already in `z` are dropped,
/// so a signed zone can be signed again.
///
/// The records are read through a registry of the zone and DNSSEC
/// handlers that the signer builds for itself, since every record must
/// encode to be ordered and signed.
pub fn sign_zone(z: &Zone, apex: &str, keys: &[Key], opts: &Options) -> Result<Zone, Error> {
    let window = check_sign_args(apex, keys, opts)?;
    let mut dz = dnssec::Zone::with_registry(registry());
    copy_unsigned(z, apex, &mut dz)?;
    add_dnskeys(&mut dz, apex, keys, opts.dnskey_ttl);
    let chain = match &opts.nsec3 {
        Some(params) => build_nsec3(&dz, apex, opts.nsec_ttl, params)?,
        None => build_nsec(&dz, apex, opts.nsec_ttl)?,
    };
    for rr in chain {
        dz.add_rr(rr);
    }
    let sigs = sign_rrsets(&dz, apex, keys, window)?;
    for rr in sigs {
        dz.add_rr(rr);
    }
    Ok(std::mem::take::<Zone>(&mut dz))
}

fn check_sign_args(apex: &str, keys: &[Key], opts: &Options) -> Result<Window, Error> {
    // `example\.` is relative (UF-014)
    if !is_fully_qualified(apex) {
        return Err(signer_err(format!("apex {apex:?} is not fully qualified")));
    }
    if keys.is_empty() {
        return Err(signer_err("no keys"));
    }
    if let Some(k) = keys.iter().find(|k| !same_name(k.owner(), apex)) {
        return Err(signer_err(format!(
            "key {} is for {}, not {apex}",
            k.key_tag(),
            k.owner()
        )));
    }
    match (opts.inception, opts.expiration) {
        (Some(inception), Some(expiration)) => Ok(Window {
            inception,
            expiration,
        }),
        _ => Err(signer_err("Inception and Expiration are required")),
    }
}

/// Copies `z` into `out` without generated records, as fresh records.
fn copy_unsigned(z: &Zone, apex: &str, out: &mut Zone) -> Result<(), Error> {
    for rr in z.all_records() {
        if is_generated_type(rr.rr_type) {
            continue;
        }
        if !is_at_or_below(&rr.label, apex) {
            return Err(signer_err(format!(
                "{} is outside the zone {apex}",
                rr.label
            )));
        }
        out.add_rr(ResourceRecord::new(
            rr.label.clone(),
            rr.ttl,
            rr.class,
            rr.rr_type,
            rr.value.clone(),
        ));
    }
    Ok(())
}

fn add_dnskeys(out: &mut Zone, apex: &str, keys: &[Key], ttl: u32) {
    let ttl = match ttl {
        0 => soa_at(out, apex).map_or(DEFAULT_TTL, |soa| soa.ttl),
        t => t,
    };
    let mut existing: HashSet<String> = out
        .find_rr_set(apex, TYPE_DNSKEY)
        .iter()
        .map(|rr| rr.value.clone())
        .collect();
    for k in keys {
        let value = k.dnskey_value();
        if existing.insert(value.clone()) {
            out.add_rr(ResourceRecord::new(apex, ttl, CLASS_IN, TYPE_DNSKEY, value));
        }
    }
}

/// The RRSIG records for every RRset that must be signed in `dz`, whose
/// denial chain is already in place.
fn sign_rrsets(
    dz: &dnssec::Zone,
    apex: &str,
    keys: &[Key],
    window: Window,
) -> Result<Vec<ResourceRecord>, Error> {
    let v = ZoneView::new(dz, apex, dz.registry())?;
    // ZoneView skips generated types, so the chain's are added here.
    let (chain, chain_owners) = chain_types_of(dz, &v);
    let (ksks, zsks) = split_keys(keys);
    let mut sigs = Vec::new();
    let mut sign = |owner: &str, t: u16| -> Result<(), Error> {
        let signers = if t == TYPE_DNSKEY { &ksks } else { &zsks };
        for k in signers {
            sigs.push(sign_rrset(dz, owner, t, apex, k, window)?);
        }
        Ok(())
    };
    let no_types = Vec::new();
    for owner in v.owners.iter().filter(|o| !v.is_occluded(o)) {
        let key = canonical_name(owner);
        let cut = v.is_cut(owner);
        let at_chain = chain.get(&key).unwrap_or(&no_types);
        for &t in v.types_at(owner).iter().chain(at_chain) {
            if cut && t != TYPE_DS && t != TYPE_NSEC {
                continue;
            }
            sign(owner, t)?;
        }
    }
    for owner in &chain_owners {
        for &t in chain.get(&canonical_name(owner)).unwrap_or(&no_types) {
            sign(owner, t)?;
        }
    }
    Ok(sigs)
}

/// The NSEC / NSEC3 / NSEC3PARAM types in `z` by owner in canonical
/// spelling, and in record order the owners that hold nothing else (the hashed NSEC3
/// owners).
fn chain_types_of(z: &Zone, v: &ZoneView) -> (HashMap<String, Vec<u16>>, Vec<String>) {
    let mut chain: HashMap<String, Vec<u16>> = HashMap::new();
    let mut chain_owners = Vec::new();
    for rr in z.all_records() {
        if !matches!(rr.rr_type, TYPE_NSEC | TYPE_NSEC3 | TYPE_NSEC3PARAM) {
            continue;
        }
        let key = canonical_name(&rr.label);
        let present = chain.entry(key.clone()).or_insert_with(|| {
            if !v.types.contains_key(&key) {
                chain_owners.push(rr.label.clone());
            }
            Vec::new()
        });
        if !present.contains(&rr.rr_type) {
            present.push(rr.rr_type);
        }
    }
    (chain, chain_owners)
}

/// (DNSKEY signers, other signers): the KSKs and the ZSKs when both kinds
/// are present, otherwise every key for both.
fn split_keys(keys: &[Key]) -> (Vec<&Key>, Vec<&Key>) {
    let (ksks, zsks): (Vec<&Key>, Vec<&Key>) = keys.iter().partition(|k| k.is_ksk());
    if ksks.is_empty() || zsks.is_empty() {
        let all: Vec<&Key> = keys.iter().collect();
        return (all.clone(), all);
    }
    (ksks, zsks)
}

/// Signs the (`owner`, `rr_type`) RRset of `dz` with `k`.
fn sign_rrset(
    dz: &dnssec::Zone,
    owner: &str,
    rr_type: u16,
    apex: &str,
    k: &Key,
    window: Window,
) -> Result<ResourceRecord, Error> {
    let no_rrset = || signer_err(format!("no {} RRset at {owner}", rr_type_name(rr_type)));
    let ttl = dz
        .find_rr_set(owner, rr_type)
        .first()
        .ok_or_else(no_rrset)?
        .ttl;
    let mut sig = Rrsig {
        type_covered: rr_type,
        algorithm: k.algorithm(),
        labels: rrsig_label_count(owner),
        original_ttl: ttl,
        expire: window.expiration,
        inception: window.inception,
        key_tag: k.key_tag(),
        signer: apex.to_owned(),
        signature: Vec::new(),
    };
    let digest = dz
        .create_digest_target(&sig, owner, rr_type)?
        .ok_or_else(no_rrset)?;
    sig.signature = k
        .sign(&digest)
        .map_err(|e| signer_err(format!("sign {owner}/{}: {e}", rr_type_name(rr_type))))?;
    Ok(ResourceRecord::new(
        owner,
        ttl,
        CLASS_IN,
        TYPE_RRSIG,
        sig.value_string(),
    ))
}

impl dnssec::Zone {
    /// Signs the (`name`, `type_covered`) RRset with `key` and returns the
    /// RRSIG record, ready to be added to the zone (dnsdata-go
    /// `Zone.SignRR`). The RRSIG is [`Rrsig::new`] with the original TTL
    /// `ttl`, the signer `key`'s owner and the validity
    /// `inception..=expire` (Unix seconds); the record's TTL is `ttl` too.
    /// `Ok(None)` when the zone has no such RRset, or one with records of
    /// more than one class. Whole zones are signed with [`sign_zone`].
    ///
    /// Needs the `signer` feature.
    pub fn sign_rr(
        &self,
        name: &str,
        ttl: u32,
        type_covered: u16,
        key: &Key,
        inception: i64,
        expire: i64,
    ) -> Result<Option<ResourceRecord>, Error> {
        let mut sig = Rrsig::new(name, ttl, type_covered, inception, expire, &key.dnskey());
        let Some(digest) = self.create_digest_target(&sig, name, type_covered)? else {
            return Ok(None);
        };
        sig.signature = key.sign(&digest)?;
        Ok(Some(ResourceRecord::new(
            name,
            ttl,
            CLASS_IN,
            TYPE_RRSIG,
            sig.value_string(),
        )))
    }
}
