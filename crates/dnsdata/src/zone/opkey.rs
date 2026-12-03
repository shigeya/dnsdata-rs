//! OPKEY RDATA (draft-shigeya-dns-opkey-00): the TLSA wire and
//! presentation format, with the field values the draft permits.

use std::fmt;

use sha2::{Digest, Sha256, Sha512};

use super::error::{presentation, rdata};
use super::tlsa::Tlsa;
use super::{Error, ResourceRecord, parse_generic_rdata};
use crate::types;
use crate::wire::{format_generic_rdata, rdata_to_string};

/// Usage DANE-EE (RFC 7218), the only usage the draft permits.
pub const OPKEY_USAGE_DANE_EE: u8 = 3;
/// Selector SPKI, the only selector the draft permits.
pub const OPKEY_SELECTOR_SPKI: u8 = 1;
/// Matching type SHA2-256.
pub const OPKEY_MATCHING_SHA256: u8 = 1;
/// Matching type SHA2-512.
pub const OPKEY_MATCHING_SHA512: u8 = 2;

/// Usage, selector and matching type ahead of the data (RFC 6698 §2.1).
const OPKEY_FIXED_LENGTH: usize = 3;
/// The permitted matching types, strongest first (draft §6.2).
const MATCHING_BY_STRENGTH: [u8; 2] = [OPKEY_MATCHING_SHA512, OPKEY_MATCHING_SHA256];
const SHA256_LENGTH: usize = 32;
const SHA512_LENGTH: usize = 64;

/// The RDATA of an OPKEY RR (draft §2), read and written through the
/// TLSA codec so the two cannot drift.
///
/// Decoding is permissive: any TLSA RDATA decodes, including values the
/// draft does not permit, because a reader must ignore such an RR rather
/// than fail on its RRset (draft §2.1). Readers filter with
/// [`Opkey::usable`]; writers build with [`Opkey::new`].
///
/// The type value is not allocated yet ([`types::opkey_type`]); until it
/// is, OPKEY RDATA is published as a TLSA RRset, and
/// [`opkey_from_tlsa`] reads it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opkey {
    /// The certificate usage.
    pub usage: u8,
    /// The selector.
    pub selector: u8,
    /// The matching type.
    pub matching_type: u8,
    /// The certificate association data.
    pub certificate_association_data: Vec<u8>,
}

impl Opkey {
    /// OPKEY RDATA for publication: usage DANE-EE, selector SPKI and
    /// `digest`. A matching type other than SHA-256 or SHA-512, or a
    /// digest of the wrong length for it, is an RDATA error (draft §2.1:
    /// it MUST NOT be published).
    pub fn new(matching_type: u8, digest: &[u8]) -> Result<Self, Error> {
        let k = Self {
            usage: OPKEY_USAGE_DANE_EE,
            selector: OPKEY_SELECTOR_SPKI,
            matching_type,
            certificate_association_data: digest.to_vec(),
        };
        k.check()?;
        Ok(k)
    }

    /// The OPKEY RDATA that publishes the key whose DER-encoded
    /// SubjectPublicKeyInfo (RFC 5280) is `spki_der`.
    pub fn for_spki(matching_type: u8, spki_der: &[u8]) -> Result<Self, Error> {
        if spki_der.is_empty() {
            return Err(rdata("OPKEY: empty SubjectPublicKeyInfo"));
        }
        let digest = digest(matching_type, spki_der)
            .ok_or_else(|| rdata(format!("OPKEY matching type {matching_type} (want 1 or 2)")))?;
        Self::new(matching_type, &digest)
    }

    /// Decodes OPKEY RDATA from its octets, whatever type number they
    /// arrived under. Fails only when `data` is shorter than the three
    /// fixed fields.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        let [usage, selector, matching_type, rest @ ..] = data else {
            return Err(rdata(format!(
                "OPKEY RDATA length {}, want at least {OPKEY_FIXED_LENGTH}",
                data.len()
            )));
        };
        Ok(Self {
            usage: *usage,
            selector: *selector,
            matching_type: *matching_type,
            certificate_association_data: rest.to_vec(),
        })
    }

    /// Parses the presentation form, which is TLSA's (`3 1 1 <hex>`), or
    /// the RFC 3597 generic form `\# <len> <hex>`.
    pub fn parse(value: &str) -> Result<Self, Error> {
        if let Some(raw) = parse_generic_rdata(value)? {
            return Self::decode(&raw);
        }
        let t = Tlsa::parse(value).map_err(|e| presentation(format!("OPKEY: {e}")))?;
        Ok(Self {
            usage: t.usage,
            selector: t.selector,
            matching_type: t.matching_type,
            certificate_association_data: t.certificate_association_data,
        })
    }

    /// Why `self` is not usable under draft §2.1 (an RDATA error naming
    /// the first field at fault), or `Ok` when it is.
    pub fn check(&self) -> Result<(), Error> {
        if self.usage != OPKEY_USAGE_DANE_EE {
            return Err(rdata(format!("OPKEY usage {} (want 3)", self.usage)));
        }
        if self.selector != OPKEY_SELECTOR_SPKI {
            return Err(rdata(format!("OPKEY selector {} (want 1)", self.selector)));
        }
        let mt = self.matching_type;
        let want = digest_length(mt)
            .ok_or_else(|| rdata(format!("OPKEY matching type {mt} (want 1 or 2)")))?;
        let got = self.certificate_association_data.len();
        if got != want {
            return Err(rdata(format!(
                "OPKEY matching type {mt} with {got} octets of data (want {want})"
            )));
        }
        Ok(())
    }

    /// Whether a verifier may use `self` (draft §2.1). An RR that is not
    /// usable is ignored; [`Opkey::check`] gives the reason.
    pub fn usable(&self) -> bool {
        self.check().is_ok()
    }

    /// The RDATA octets.
    pub fn rdata(&self) -> Vec<u8> {
        let mut out = vec![self.usage, self.selector, self.matching_type];
        out.extend_from_slice(&self.certificate_association_data);
        out
    }
}

/// The presentation form, as TLSA presents it (the generic form when
/// there is no certificate association data).
impl fmt::Display for Opkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let data = self.rdata();
        let s = rdata_to_string(&data, types::TYPE_TLSA, &data, 0)
            .unwrap_or_else(|_| format_generic_rdata(&data));
        f.write_str(&s)
    }
}

/// Reads the records of a TLSA RRset as OPKEY RDATA: the transitional
/// form (draft §4.1, §4.3). It does not filter; use [`Opkey::usable`] or
/// [`match_opkey_spki`]. A record that is not TLSA, or whose value does
/// not decode, fails the call.
pub fn opkey_from_tlsa<'a>(
    rrs: impl IntoIterator<Item = &'a ResourceRecord>,
) -> Result<Vec<Opkey>, Error> {
    rrs.into_iter()
        .enumerate()
        .map(|(i, rr)| {
            if rr.rr_type != types::TYPE_TLSA {
                return Err(rdata(format!("OPKEYFromTLSA: record {i} is not TLSA")));
            }
            Opkey::parse(&rr.value)
        })
        .collect()
}

/// Whether the key whose DER SubjectPublicKeyInfo is `spki_der` is
/// listed in `keys`, by draft §6.2: unusable records are discarded; the
/// strongest matching type in `supported` that a usable record carries
/// is selected (SHA-512 over SHA-256); the key matches if a usable
/// record of that type carries its digest. An empty `supported` means
/// both. No usable record of a supported type is no match, not an error.
///
/// The records must come from an answer the caller has validated; the
/// DNSSEC status is not checked here (draft §6.1). An empty `spki_der`
/// or a supported value other than 1 or 2 is [`Error::OpkeyMatch`].
pub fn match_opkey_spki(spki_der: &[u8], keys: &[Opkey], supported: &[u8]) -> Result<bool, Error> {
    if spki_der.is_empty() {
        return Err(Error::OpkeyMatch("empty SubjectPublicKeyInfo".to_owned()));
    }
    let supported = if supported.is_empty() {
        &MATCHING_BY_STRENGTH[..]
    } else {
        supported
    };
    if let Some(mt) = supported.iter().find(|&&mt| digest_length(mt).is_none()) {
        return Err(Error::OpkeyMatch(format!(
            "unsupported matching type {mt} (want 1 or 2)"
        )));
    }
    let Some(selected) = strongest_matching(keys, supported) else {
        return Ok(false);
    };
    let Some(want) = digest(selected, spki_der) else {
        return Ok(false);
    };
    Ok(keys.iter().any(|k| {
        k.matching_type == selected && k.usable() && k.certificate_association_data == want
    }))
}

/// The strongest matching type in `supported` that a usable record of
/// `keys` carries.
fn strongest_matching(keys: &[Opkey], supported: &[u8]) -> Option<u8> {
    MATCHING_BY_STRENGTH.into_iter().find(|mt| {
        supported.contains(mt) && keys.iter().any(|k| k.matching_type == *mt && k.usable())
    })
}

fn digest_length(matching_type: u8) -> Option<usize> {
    match matching_type {
        OPKEY_MATCHING_SHA256 => Some(SHA256_LENGTH),
        OPKEY_MATCHING_SHA512 => Some(SHA512_LENGTH),
        _ => None,
    }
}

fn digest(matching_type: u8, data: &[u8]) -> Option<Vec<u8>> {
    match matching_type {
        OPKEY_MATCHING_SHA256 => Some(Sha256::digest(data).to_vec()),
        OPKEY_MATCHING_SHA512 => Some(Sha512::digest(data).to_vec()),
        _ => None,
    }
}
