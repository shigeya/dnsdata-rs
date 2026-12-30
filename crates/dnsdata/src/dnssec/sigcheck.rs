//! The outcome of checking one RRSIG, and why it failed.

use std::cell::LazyCell;
use std::fmt;

use super::canon::signer_contains;
use super::error::join;
use super::verified_signatures::verify_with;
use super::{Dnskey, Error, KeyVerifyMode, Rrsig, Zone};

/// `a - b`, two times in seconds, in the serial number arithmetic of
/// RFC 1982, in which the 32-bit times of an RRSIG are compared (RFC 4034
/// §3.1.5): `b` is before the times up to 2^31 - 1 seconds after it, also
/// where the 32 bits start again at 0, in 2106 (UF-070). Of two times 2^31
/// seconds apart, which have no order, `a` counts as the one before.
pub(crate) fn serial_sub(a: i64, b: i64) -> i32 {
    (a as u32).wrapping_sub(b as u32) as i32
}

/// The outcome of checking one RRSIG ([`Zone::check_rrsig`]). Its string
/// form is the kebab-case name the verifier writes in JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigStatus {
    /// The signature verified (in the requested key mode).
    Verified,
    /// The zone's clock is after the expiration.
    Expired,
    /// The zone's clock is before the inception.
    NotYetValid,
    /// The signing key's algorithm is not implemented.
    UnsupportedAlgorithm,
    /// No DNSKEY at the signer has the RRSIG's key tag and algorithm, or
    /// none of them is a zone key (the Zone Key flag set, protocol 3, not
    /// revoked), or none is accepted in the requested [`KeyVerifyMode`].
    NoMatchingKey,
    /// The signature does not verify under any accepted key, or the key
    /// or signature is malformed, or the covered RRset is absent.
    Invalid,
}

impl SigStatus {
    /// `"verified"`, `"expired"`, `"not-yet-valid"`,
    /// `"unsupported-algorithm"`, `"no-matching-key"` or `"invalid"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Expired => "expired",
            Self::NotYetValid => "not-yet-valid",
            Self::UnsupportedAlgorithm => "unsupported-algorithm",
            Self::NoMatchingKey => "no-matching-key",
            Self::Invalid => "invalid",
        }
    }

    /// Whether this is [`SigStatus::Verified`].
    pub fn is_verified(self) -> bool {
        self == Self::Verified
    }
}

impl fmt::Display for SigStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The outcome of checking one RRSIG of an RRset
/// ([`Zone::check_rrset`]); `error` is set when the check could not be
/// carried out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigResult {
    /// The RRSIG checked.
    pub rrsig: Rrsig,
    /// Its status.
    pub status: SigStatus,
    /// The error met, if any.
    pub error: Option<Error>,
}

/// RFC 4035 §5.3.3 "any valid" over `results`: `Ok(true)` when one
/// verified, otherwise the first error met, or `Ok(false)`. This is what
/// [`Zone::verify_rrset`] gives for the same RRset.
pub fn rrset_verified(results: &[SigResult]) -> Result<bool, Error> {
    if results.iter().any(|r| r.status.is_verified()) {
        return Ok(true);
    }
    match results.iter().find_map(|r| r.error.clone()) {
        Some(e) => Err(e),
        None => Ok(false),
    }
}

impl Zone {
    /// Checks one RRSIG against the RRset it covers and says why it
    /// failed. The checks run in this order, the first failing one
    /// deciding: the validity window (only with a clock); signer
    /// containment ([`SigStatus::Invalid`] when the owner the RRSIG
    /// rebuilds is not at or below its signer: RFC 4035 §5.3.1, §5.3.2,
    /// draft-zhang-dnssec-wildcard-validation-03 §4.1); the keys at the
    /// signer with the key tag and algorithm, without those that are not
    /// zone keys (RFC 4035 §5.3.1: the Zone Key flag set, and protocol 3)
    /// or are revoked (RFC 5011 §2.1: the REVOKE flag); the key mode, which keeps the keys it accepts
    /// ([`SigStatus::NoMatchingKey`] when none is left); the signature,
    /// which verifies under any one of the remaining keys, or else takes
    /// the status and error of the first.
    pub fn check_rrsig(
        &self,
        name: &str,
        type_covered: u16,
        rrsig: &Rrsig,
        mode: KeyVerifyMode,
    ) -> (SigStatus, Option<Error>) {
        self.check_rrsig_among(name, rrsig, mode, None, &|| {
            self.create_digest_target(rrsig, name, type_covered)
        })
    }

    /// [`Zone::check_rrsig`] with the DNSKEYs at the signer, when they have
    /// been read already, and what gives the data the RRSIG covers, which is
    /// asked only when there is a key to check it with.
    fn check_rrsig_among(
        &self,
        name: &str,
        rrsig: &Rrsig,
        mode: KeyVerifyMode,
        keys_at_signer: Option<&[Dnskey]>,
        digest_target: &dyn Fn() -> Result<Option<Vec<u8>>, Error>,
    ) -> (SigStatus, Option<Error>) {
        if let Some(s) = self.validity_status(rrsig) {
            return (s, None);
        }
        if !signer_contains(name, &rrsig.signer, rrsig.labels) {
            return (SigStatus::Invalid, None);
        }
        let mut candidates = match keys_at_signer {
            Some(keys) => keys
                .iter()
                .filter(|k| k.key_tag == rrsig.key_tag && k.algorithm == rrsig.algorithm)
                .cloned()
                .collect(),
            None => self.find_dnskeys(&rrsig.signer, rrsig.key_tag, rrsig.algorithm),
        };
        candidates.retain(Dnskey::signs_zone_data);
        let (keys, err) = self.keys_for_mode(candidates, mode);
        if keys.is_empty() {
            return (SigStatus::NoMatchingKey, err);
        }
        match digest_target() {
            Err(e) => (SigStatus::Invalid, Some(e)),
            Ok(None) => (SigStatus::Invalid, None),
            Ok(Some(target)) => verify_with_any(
                &keys,
                verify_with(self.verified_signatures(), &target, &rrsig.signature),
            ),
        }
    }

    /// Checks every RRSIG over (`name`, `type_covered`), from `signer`
    /// only when given, and returns one result per RRSIG in zone order.
    /// Unlike [`Zone::verify_rrset`] it does not stop at the first that
    /// verifies.
    pub fn check_rrset(
        &self,
        name: &str,
        type_covered: u16,
        mode: KeyVerifyMode,
        signer: Option<&str>,
    ) -> Vec<SigResult> {
        // With a signer the DNSKEYs are the same for every RRSIG, and are
        // read once: a zone can have many. So is the RRset.
        let keys: Option<Vec<Dnskey>> = signer
            .filter(|s| !s.is_empty())
            .map(|s| self.dnskeys_at(s).collect());
        let covered = LazyCell::new(|| self.canonical_rrset(name, type_covered));
        self.find_rrsigs(name, type_covered, signer)
            .into_iter()
            .map(|rrsig| {
                let digest_target = || match &*covered {
                    Some(rrset) => rrset.digest_target(&rrsig).map(Some),
                    None => Ok(None),
                };
                let (status, error) =
                    self.check_rrsig_among(name, &rrsig, mode, keys.as_deref(), &digest_target);
                SigResult {
                    rrsig,
                    status,
                    error,
                }
            })
            .collect()
    }

    /// Where the clock stands against the RRSIG's window (both ends
    /// inclusive): `None` inside it, or without a clock.
    fn validity_status(&self, rrsig: &Rrsig) -> Option<SigStatus> {
        let now = self.now()?;
        if now < 0 || serial_sub(now, rrsig.inception) < 0 {
            Some(SigStatus::NotYetValid)
        } else if serial_sub(rrsig.expire, now) < 0 {
            Some(SigStatus::Expired)
        } else {
            None
        }
    }

    /// The candidate keys `mode` accepts as signers, with the first error
    /// met while deciding. No key's SEP flag is consulted.
    ///
    /// - `None`: every key.
    /// - `Ksk`: the authenticated KSKs.
    /// - `Zsk`: every key, when the DNSKEY RRset at the signer (which
    ///   holds them all) verifies in `Ksk` mode; otherwise none.
    /// - `Csk`: as `Zsk`, or else the authenticated KSKs.
    fn keys_for_mode(
        &self,
        keys: Vec<Dnskey>,
        mode: KeyVerifyMode,
    ) -> (Vec<Dnskey>, Option<Error>) {
        let Some(first) = keys.first() else {
            return (keys, None);
        };
        match mode {
            KeyVerifyMode::None => (keys, None),
            KeyVerifyMode::Ksk => self.authenticated_ksks(keys),
            KeyVerifyMode::Zsk => match self.verify_zsk(first) {
                Ok(true) => (keys, None),
                Ok(false) => (Vec::new(), None),
                Err(e) => (Vec::new(), Some(e)),
            },
            KeyVerifyMode::Csk => {
                let zsk_err = match self.verify_zsk(first) {
                    Ok(true) => return (keys, None),
                    Ok(false) => None,
                    Err(e) => Some(e),
                };
                let (ksks, err) = self.authenticated_ksks(keys);
                (ksks, join(zsk_err, err))
            }
        }
    }

    /// The keys that are authenticated KSKs, with the first error met.
    fn authenticated_ksks(&self, keys: Vec<Dnskey>) -> (Vec<Dnskey>, Option<Error>) {
        let mut first_err = None;
        let ksks = keys
            .into_iter()
            .filter(|k| match self.verify_ksk(k) {
                Ok(ok) => ok,
                Err(e) => {
                    first_err.get_or_insert(e);
                    false
                }
            })
            .collect();
        (ksks, first_err)
    }
}

/// Checks a signature under each key in turn with `verify`: verified as
/// soon as one verifies, otherwise the status and error of the first.
fn verify_with_any(
    keys: &[Dnskey],
    verify: impl Fn(&Dnskey) -> Result<bool, Error>,
) -> (SigStatus, Option<Error>) {
    let mut first = None;
    for k in keys {
        let outcome = verify(k);
        if outcome == Ok(true) {
            return (SigStatus::Verified, None);
        }
        first.get_or_insert(outcome);
    }
    match first {
        Some(Err(e)) if e.is_unsupported_algorithm() => (SigStatus::UnsupportedAlgorithm, Some(e)),
        Some(Err(e)) => (SigStatus::Invalid, Some(e)),
        _ => (SigStatus::Invalid, None),
    }
}
