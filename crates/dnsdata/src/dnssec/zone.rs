//! A zone with the DNSSEC lookups and checks the chain validator needs.

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use super::canon::{equal_canonical_names, label_count, last_n_labels, wildcard_at};
use super::ds::supports_digest_type;
use super::{Dnskey, Ds, Error, Rrsig, VerifiedSignatures};
use crate::types::{self, TYPE_DNSKEY, TYPE_DS, TYPE_RRSIG, rr_type_name};
use crate::wire::{Builder, canonical_rdata, domain_name_to_wire};
use crate::zone::{self, RecordHandler, Registry, ResourceRecord};

/// The caller's clock: the current time in Unix seconds. The crate never
/// reads the system clock itself.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The key checks [`Zone::verify_rrsig`] makes on top of the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyVerifyMode {
    /// The signature only.
    None,
    /// The signing key must be a ZSK: a member of the DNSKEY RRset at the
    /// signer, which itself verifies in [`KeyVerifyMode::Ksk`].
    Zsk,
    /// The signing key must be an authenticated KSK: added with
    /// [`Zone::add_trusted_key`], or matched by a DS record at its owner
    /// in the parent zone. The SEP flag is not consulted (RFC 4034
    /// §2.1.1: it is a hint only).
    Ksk,
    /// The signing key may be either (a Combined Signing Key).
    Csk,
}

/// A [`zone::Zone`] with the DNSSEC helpers of the chain validator:
/// RRSIG, DNSKEY and DS lookup, the RFC 4034 §6.2 digest target,
/// signature verification under a key mode, and a parent zone whose DS
/// records authenticate this zone's keys.
///
/// The zone owns the [`Registry`] it reads record handlers through;
/// [`Zone::new`] starts with the DNSSEC handlers. The records are reached
/// through `Deref` to [`zone::Zone`], as dnsdata-go embeds it: the
/// handlers are built from the records on each lookup, so changing the
/// records through `DerefMut` keeps the zone consistent.
#[derive(Clone)]
pub struct Zone {
    records: zone::Zone,
    parent: Option<Arc<Zone>>,
    trusted: Vec<Dnskey>,
    clock: Option<Clock>,
    verified: Option<Arc<VerifiedSignatures>>,
    registry: Registry,
    serial: u64,
}

impl Default for Zone {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for Zone {
    type Target = zone::Zone;

    fn deref(&self) -> &zone::Zone {
        &self.records
    }
}

impl DerefMut for Zone {
    fn deref_mut(&mut self) -> &mut zone::Zone {
        &mut self.records
    }
}

impl fmt::Debug for Zone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Zone")
            .field("records", &self.records)
            .field("has_parent", &self.parent.is_some())
            .field("trusted", &self.trusted)
            .field("has_clock", &self.clock.is_some())
            .field("registry", &self.registry)
            .finish()
    }
}

impl Zone {
    /// An empty zone whose registry holds the DNSSEC handlers.
    pub fn new() -> Self {
        Self::with_registry(Registry::with_dnssec_handlers())
    }

    /// An empty zone reading handlers through `registry`.
    pub fn with_registry(registry: Registry) -> Self {
        Self {
            records: zone::Zone::new(),
            parent: None,
            trusted: Vec::new(),
            clock: None,
            verified: None,
            registry,
            serial: 0,
        }
    }

    /// An empty zone with the registry, the clock and the signatures
    /// remembered of this one.
    pub(crate) fn empty_like(&self) -> Self {
        Self {
            clock: self.clock.clone(),
            verified: self.verified.clone(),
            ..Self::with_registry(self.registry.clone())
        }
    }

    /// Makes the RRSIG checks remember in `verified` the signatures that
    /// verify, and skip the public-key computation for those it holds
    /// already. With `None` (the default) every signature is computed.
    pub(crate) fn set_verified_signatures(&mut self, verified: Option<Arc<VerifiedSignatures>>) {
        self.verified = verified;
    }

    pub(super) fn verified_signatures(&self) -> Option<&VerifiedSignatures> {
        self.verified.as_deref()
    }

    /// The number that tells the zones of one validation apart, 0 when none
    /// was given. A clone keeps it.
    pub(crate) fn serial(&self) -> u64 {
        self.serial
    }

    pub(crate) fn set_serial(&mut self, serial: u64) {
        self.serial = serial;
    }

    /// The registry the zone reads handlers through.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Replaces the registry.
    pub fn set_registry(&mut self, registry: Registry) {
        self.registry = registry;
    }

    /// The handler of `rr` from the zone's registry.
    pub fn handler(&self, rr: &ResourceRecord) -> Option<Box<dyn RecordHandler>> {
        rr.handler(&self.registry)
    }

    /// The handler of `rr`, if it is a `T`.
    fn handler_as<T: Clone + 'static>(&self, rr: &ResourceRecord) -> Option<T> {
        self.handler(rr)?.as_any().downcast_ref::<T>().cloned()
    }

    /// With a clock, an RRSIG verifies only inside its validity window
    /// (RFC 4034 §3.1.5, RFC 4035 §5.3.1), both ends inclusive. Without
    /// one (the default) the window is not checked.
    pub fn set_clock(&mut self, clock: Option<Clock>) {
        self.clock = clock;
    }

    /// The parent zone, if any.
    pub fn parent(&self) -> Option<&Zone> {
        self.parent.as_deref()
    }

    /// Attaches the parent zone. In [`KeyVerifyMode::Ksk`] a key is
    /// authenticated by a DS record at its owner in the parent; the
    /// caller has validated that DS RRset.
    ///
    /// The parent is shared, not borrowed: fill it before wrapping it in
    /// the `Arc` (dnsdata-go shares a pointer, so records added to the
    /// parent later are seen; here they are not). A chain cannot loop.
    pub fn set_parent(&mut self, parent: Option<Arc<Zone>>) {
        self.parent = parent;
    }

    /// Authenticates `key` as a key-signing key of the zone at its owner
    /// name, as a trust anchor or a DS match the caller established does.
    /// A copy is kept.
    pub fn add_trusted_key(&mut self, key: &Dnskey) {
        self.trusted.push(key.clone());
    }

    /// Whether `key` equals a key added with [`Zone::add_trusted_key`]:
    /// same owner name (compared canonically) and RDATA.
    pub fn is_trusted_key(&self, key: &Dnskey) -> bool {
        self.trusted.iter().any(|t| same_key(t, key))
    }

    /// The RRSIGs over the RRset (`name`, `type_covered`), from `signer`
    /// only when given (an empty signer, as in dnsdata-go, filters
    /// nothing; the signer is compared as a name, case-insensitively and
    /// with or without the final dot), in zone order. An RRSIG of another
    /// class than the RRset is not one over it (RFC 4035 §5.3.1, UF-069);
    /// without an RRset, those of every class are returned.
    pub fn find_rrsigs(&self, name: &str, type_covered: u16, signer: Option<&str>) -> Vec<Rrsig> {
        let signer = signer.filter(|s| !s.is_empty());
        let covered = self.find_rr_set(name, type_covered).first();
        self.find_rr_set(name, TYPE_RRSIG)
            .iter()
            .filter(|rr| covered.is_none_or(|c| rr.class == c.class))
            .filter_map(|rr| self.handler_as::<Rrsig>(rr))
            .filter(|s| s.type_covered == type_covered)
            .filter(|s| signer.is_none_or(|want| equal_canonical_names(&s.signer, want)))
            .collect()
    }

    /// Every DNSKEY at `signer` with `key_tag` and `algorithm`, in zone
    /// order. Key tags are not unique (RFC 4035 §5.3.1), so a signature
    /// is tried against each.
    pub fn find_dnskeys(&self, signer: &str, key_tag: u16, algorithm: u8) -> Vec<Dnskey> {
        self.dnskeys_at(signer)
            .filter(|k| k.key_tag == key_tag && k.algorithm == algorithm)
            .collect()
    }

    /// The first DNSKEY at `signer`, with `key_tag` when one is given
    /// (dnsdata-go's key tag 0, "any", is `None` here; `Some(0)` matches
    /// tag 0).
    pub fn find_dnskey(&self, signer: &str, key_tag: Option<u16>) -> Option<Dnskey> {
        self.dnskeys_at(signer)
            .find(|k| key_tag.is_none_or(|t| k.key_tag == t))
    }

    /// Every DNSKEY at `owner`, in zone order.
    pub(crate) fn dnskeys_at(&self, owner: &str) -> impl Iterator<Item = Dnskey> + '_ {
        self.find_rr_set(owner, TYPE_DNSKEY)
            .iter()
            .filter_map(|rr| self.handler_as::<Dnskey>(rr))
    }

    /// The data an RRSIG signature covers (RFC 4034 §6.2): the RRSIG
    /// RDATA without the signature, then `owner + type + class + original
    /// TTL + RDATA` of each member of the RRset in canonical order,
    /// duplicates dropped (§6.3). `Ok(None)` when there is no RRset
    /// (`name`, `type_covered`), or its records are of more than one class
    /// (an RRset has one, RFC 2181 §5, which the signature covers): the
    /// signature cannot verify.
    ///
    /// When the RRSIG's label count is below that of `name`, the answer
    /// was expanded from a wildcard (RFC 4035 §5.3.2), and the owner
    /// signed is `*.` and the right-most label-count labels of `name`.
    pub fn create_digest_target(
        &self,
        rrsig: &Rrsig,
        name: &str,
        type_covered: u16,
    ) -> Result<Option<Vec<u8>>, Error> {
        self.canonical_rrset(name, type_covered)
            .map_or(Ok(None), |covered| covered.digest_target(rrsig).map(Some))
    }

    /// The RRset (`name`, `rr_type`) in the form its RRSIGs cover; `None`
    /// when there is no RRset to cover.
    pub(super) fn canonical_rrset<'a>(
        &'a self,
        name: &'a str,
        rr_type: u16,
    ) -> Option<CanonicalRrset<'a>> {
        let rrset = self.find_rr_set(name, rr_type);
        let first = rrset.first()?;
        if rrset.iter().any(|rr| rr.class != first.class) {
            return None;
        }
        Some(CanonicalRrset {
            name,
            first,
            bodies: self.canonical_bodies(rrset),
        })
    }

    fn canonical_bodies(&self, rrset: &[ResourceRecord]) -> Result<Vec<Vec<u8>>, Error> {
        let mut bodies = rrset
            .iter()
            .map(|rr| self.wire_body_of(rr))
            .collect::<Result<Vec<_>, _>>()?;
        // RFC 4034 §6.3: ordered by the RDATA alone, without RDLENGTH.
        bodies.sort_by(|a, b| a[2..].cmp(&b[2..]));
        bodies.dedup();
        Ok(bodies)
    }

    /// `rdlength + rdata` of `rr`; an error when nothing encodes it.
    fn wire_body_of(&self, rr: &ResourceRecord) -> Result<Vec<u8>, Error> {
        let mut b = Builder::new();
        rr.wire_body(&self.registry, &mut b)
            .map_err(|e| Error::Dnssec(format!("wire body for {}: {e}", rr.label)))?;
        if b.len() < 2 {
            let handlers = if is_dnssec_type(rr.rr_type) {
                "the DNSSEC"
            } else {
                "the zone"
            };
            return Err(Error::Dnssec(format!(
                "no encoder for {} {} (register {handlers} handlers in the zone's registry, \
                 or keep the received RDATA with ResourceRecord::with_rdata)",
                rr.label,
                rr_type_name(rr.rr_type)
            )));
        }
        // A record held as octets is encoded with its names as received.
        let (rdlength, rdata) = b.as_bytes().split_at(2);
        Ok([rdlength, &canonical_rdata(rr.rr_type, rdata)].concat())
    }

    /// Whether one RRSIG verifies over the RRset it covers.
    /// [`Zone::check_rrsig`] makes the same check and says why it fails;
    /// this is `Ok(status == Verified)`, or the error it met.
    pub fn verify_rrsig(
        &self,
        name: &str,
        type_covered: u16,
        rrsig: &Rrsig,
        mode: KeyVerifyMode,
    ) -> Result<bool, Error> {
        match self.check_rrsig(name, type_covered, rrsig, mode) {
            (_, Some(e)) => Err(e),
            (status, None) => Ok(status.is_verified()),
        }
    }

    /// RFC 4035 §5.3.3 "any valid": `Ok(true)` as soon as one RRSIG over
    /// the RRset (from `signer` when given) verifies; otherwise the first
    /// error met, or `Ok(false)`.
    pub fn verify_rrset(
        &self,
        name: &str,
        type_covered: u16,
        mode: KeyVerifyMode,
        signer: Option<&str>,
    ) -> Result<bool, Error> {
        let mut first_err = None;
        for sig in self.find_rrsigs(name, type_covered, signer) {
            match self.verify_rrsig(name, type_covered, &sig, mode) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        first_err.map_or(Ok(false), Err)
    }

    /// Whether the DS RRset for `child` verifies under the parent's keys
    /// (descending a chain from parent to child). `Ok(false)` without a
    /// parent.
    pub fn verify_ds_rrset(&self, child: &str) -> Result<bool, Error> {
        match &self.parent {
            Some(p) => p.verify_rrset(child, TYPE_DS, KeyVerifyMode::None, None),
            None => Ok(false),
        }
    }

    /// Whether `key` is an authenticated KSK: trusted, or matched by a DS
    /// in the parent.
    pub(super) fn verify_ksk(&self, key: &Dnskey) -> Result<bool, Error> {
        if self.is_trusted_key(key) {
            return Ok(true);
        }
        self.verify_delegation_signer(key)
    }

    /// Whether `key` is a valid ZSK: the DNSKEY RRset at its owner
    /// verifies under an authenticated KSK.
    pub(super) fn verify_zsk(&self, key: &Dnskey) -> Result<bool, Error> {
        self.verify_rrset(key.label(), TYPE_DNSKEY, KeyVerifyMode::Ksk, None)
    }

    /// Whether a DS at `key`'s owner in the parent matches it. A zone
    /// without a parent has no DS to match: a DS at its own apex is never
    /// consulted.
    fn verify_delegation_signer(&self, key: &Dnskey) -> Result<bool, Error> {
        let Some(parent) = &self.parent else {
            return Ok(false);
        };
        for rr in parent.find_rr_set(key.label(), TYPE_DS) {
            let Some(ds) = self.handler_as::<Ds>(rr) else {
                continue;
            };
            if !supports_digest_type(ds.digest_type) || ds.algorithm != key.algorithm {
                continue;
            }
            if ds.verify_digest(&key.ds_digest_data()?)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The zone's clock, if set.
    pub(super) fn now(&self) -> Option<i64> {
        self.clock.as_ref().map(|c| c())
    }
}

/// An RRset in the form its RRSIGs cover: what is the same for all of them,
/// so that an RRset with many is encoded and sorted once.
pub(super) struct CanonicalRrset<'a> {
    name: &'a str,
    first: &'a ResourceRecord,
    /// RDLENGTH and RDATA, sorted, each once; or why they could not be made.
    bodies: Result<Vec<Vec<u8>>, Error>,
}

impl CanonicalRrset<'_> {
    /// What `rrsig` covers of the RRset; see [`Zone::create_digest_target`].
    pub(super) fn digest_target(&self, rrsig: &Rrsig) -> Result<Vec<u8>, Error> {
        let labels = usize::from(rrsig.labels);
        let owner = if labels < label_count(self.name) {
            wildcard_at(&last_n_labels(self.name, labels))
        } else {
            self.first.label.clone()
        };
        let header = wire_header(&owner, self.first.rr_type, self.first.class)
            .map_err(|e| Error::Dnssec(format!("wire header: {e}")))?;
        let bodies = self.bodies.as_ref().map_err(Clone::clone)?;

        let mut out = Builder::new();
        out.append_bytes(&rrsig.rdata_digest_target()?);
        for body in bodies {
            out.append_bytes(&header);
            out.append_u32(rrsig.original_ttl);
            out.append_bytes(body);
        }
        Ok(out.into_bytes())
    }
}

/// Whether `a` and `b` are the same DNSKEY: owner name and RDATA.
fn same_key(a: &Dnskey, b: &Dnskey) -> bool {
    equal_canonical_names(a.label(), b.label())
        && a.flags == b.flags
        && a.protocol == b.protocol
        && a.algorithm == b.algorithm
        && a.key_data == b.key_data
}

/// `owner (wire) + type + class`.
fn wire_header(owner: &str, rr_type: u16, class: u16) -> Result<Vec<u8>, Error> {
    let mut b = Builder::new();
    b.append_bytes(&domain_name_to_wire(owner)?);
    b.append_u16(rr_type);
    b.append_u16(class);
    Ok(b.into_bytes())
}

fn is_dnssec_type(t: u16) -> bool {
    matches!(
        t,
        types::TYPE_DNSKEY
            | types::TYPE_CDNSKEY
            | types::TYPE_RRSIG
            | types::TYPE_DS
            | types::TYPE_CDS
            | types::TYPE_NSEC
            | types::TYPE_NSEC3
            | types::TYPE_NSEC3PARAM
    )
}
