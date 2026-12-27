//! Reason codes: the machine-readable cause of a failing verdict.

use std::fmt;

use serde::{Serialize, Serializer};

use super::chain::HopOutcome;
use super::errors::{Error, Failure};
use super::sig_checks::SigChecker;
use super::sigcheck::sig_checks;
use super::{SigCheck, ValidationResult, Verdict, Verifier};
use crate::dnssec::{KeyVerifyMode, SigResult, SigStatus, Zone, rrset_verified};

/// The cause in [`ValidationResult::reason_code`]. Each maps to an
/// [`Error`] test (`is_*`) that [`ValidationResult::err`] satisfies.
///
/// More codes may be added in a minor release, so a `match` on it needs
/// a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReasonCode {
    /// `"no-ds"`: an Insecure delegation whose DS is proven absent by an
    /// NSEC, or by an NSEC3 matching the child's name
    /// ([`Error::is_no_ds`]).
    NoDs,
    /// `"opt-out"`: an Insecure delegation inferred from a closest encloser
    /// proof whose next closer name is covered by an NSEC3 with the Opt-Out
    /// flag (RFC 5155 §6, §9.2), or a denial or a wildcard answer whose
    /// next closer name is covered by one. It proves only that no signed
    /// delegation exists there, not that the DS is absent
    /// ([`Error::is_no_ds`]).
    OptOut,
    /// `"ds-unsupported"`: an Insecure delegation whose DS RRset holds no
    /// DS of an implemented algorithm and digest type (RFC 4035 §5.2,
    /// RFC 6840 §5.2) ([`Error::is_no_ds`]).
    DsUnsupported,
    /// `"no-dnskey"`: a child zone with a DS has no DNSKEY
    /// ([`Error::is_no_dnskey`]).
    NoDnskey,
    /// `"trust-anchor-mismatch"`: no root key matches a trust anchor, or
    /// none is configured ([`Error::is_trust_anchor_mismatch`]).
    TrustAnchorMismatch,
    /// `"ds-mismatch"`: no child DNSKEY matches a parent DS
    /// ([`Error::is_ds_mismatch`]).
    DsMismatch,
    /// `"no-rrsig"`: an RRset that must be signed has no RRSIG by the zone
    /// it was looked up in (an RRSIG by another signer is not checked)
    /// ([`Error::is_sig_invalid`]).
    NoRrsig,
    /// `"no-matching-key"`: no DNSKEY matches the RRSIGs (signer, key
    /// tag), or the key is not authenticated ([`Error::is_sig_invalid`]).
    NoMatchingKey,
    /// `"sig-invalid"`: a signature does not verify
    /// ([`Error::is_sig_invalid`]).
    SigInvalid,
    /// `"sig-expired"`: the clock is after the expiration
    /// ([`Error::is_sig_expired`]).
    SigExpired,
    /// `"sig-not-yet-valid"`: the clock is before the inception
    /// ([`Error::is_sig_expired`]).
    SigNotYetValid,
    /// `"unsupported-algorithm"`: every RRSIG uses an algorithm the
    /// library does not implement ([`Error::is_unsupported_algorithm`]).
    /// Set on the Indeterminate result `validate` returns with an
    /// [`Error::Verifier`].
    UnsupportedAlgorithm,
    /// `"alias-loop"`: a CNAME / DNAME chain revisits a name.
    AliasLoop,
    /// `"alias-limit"`: more than [`super::MAX_ALIAS_HOPS`] redirects.
    AliasLimit,
    /// `"alias-target-invalid"`: a CNAME / DNAME target is empty or
    /// cannot be synthesised.
    AliasTargetInvalid,
    /// `"wildcard-proof-missing"`: a wildcard-synthesised answer lacks
    /// the proof that the next closer name does not exist.
    WildcardProofMissing,
    /// `"sig-check-limit"`: the responses ask for more signature checks
    /// than one validation makes.
    SigCheckLimit,
}

impl ReasonCode {
    /// The kebab-case string written in JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoDs => "no-ds",
            Self::OptOut => "opt-out",
            Self::DsUnsupported => "ds-unsupported",
            Self::NoDnskey => "no-dnskey",
            Self::TrustAnchorMismatch => "trust-anchor-mismatch",
            Self::DsMismatch => "ds-mismatch",
            Self::NoRrsig => "no-rrsig",
            Self::NoMatchingKey => "no-matching-key",
            Self::SigInvalid => "sig-invalid",
            Self::SigExpired => "sig-expired",
            Self::SigNotYetValid => "sig-not-yet-valid",
            Self::UnsupportedAlgorithm => "unsupported-algorithm",
            Self::AliasLoop => "alias-loop",
            Self::AliasLimit => "alias-limit",
            Self::AliasTargetInvalid => "alias-target-invalid",
            Self::WildcardProofMissing => "wildcard-proof-missing",
            Self::SigCheckLimit => "sig-check-limit",
        }
    }

    /// The text of dnsdata-go's sentinel for the code; `None` for the
    /// codes that map to `ErrBogus` alone.
    pub(super) fn sentinel_text(self) -> Option<&'static str> {
        Some(match self {
            Self::NoDs | Self::OptOut | Self::DsUnsupported => "verifier: no DS records",
            Self::NoDnskey => "verifier: no DNSKEY records",
            Self::TrustAnchorMismatch => "verifier: root KSK does not match any trust anchor",
            Self::DsMismatch => "verifier: no DNSKEY matches a DS",
            Self::NoRrsig | Self::NoMatchingKey | Self::SigInvalid => "verifier: no valid RRSIG",
            Self::SigExpired | Self::SigNotYetValid => "verifier: RRSIG outside validity window",
            Self::UnsupportedAlgorithm => "verifier: unsupported algorithm",
            Self::AliasLoop
            | Self::AliasLimit
            | Self::AliasTargetInvalid
            | Self::WildcardProofMissing
            | Self::SigCheckLimit => return None,
        })
    }
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ReasonCode {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl ValidationResult {
    /// The failure of the result as an [`Error::Failure`], or `None` when
    /// there is no reason code (the secure verdicts, and an Indeterminate
    /// without a known cause). Its text carries the failure point and
    /// reason (`bogus_at` / `bogus_reason`, or `insecure_at` /
    /// `insecure_reason` for Insecure):
    ///
    /// ```text
    /// if res.err().is_some_and(|e| e.is_sig_expired()) { … }
    /// ```
    pub fn err(&self) -> Option<Error> {
        let code = self.reason_code?;
        Some(Error::Failure(Failure {
            verdict: self.verdict,
            code,
            detail: self.failure_detail(code),
        }))
    }

    /// `"<code> at <zone>: <reason>"` from the fields of the verdict.
    fn failure_detail(&self, code: ReasonCode) -> String {
        let (at, reason) = if self.verdict == Verdict::Insecure {
            (&self.insecure_at, &self.insecure_reason)
        } else {
            (&self.bogus_at, &self.bogus_reason)
        };
        let mut detail = code.as_str().to_string();
        if !at.is_empty() {
            detail.push_str(" at ");
            detail.push_str(at);
        }
        if !reason.is_empty() {
            detail.push_str(": ");
            detail.push_str(reason);
        }
        detail
    }
}

/// RRSIG failures in rank order: the first status present among an
/// RRset's RRSIGs names the RRset's failure.
const SIG_FAILURE_ORDER: [(SigStatus, ReasonCode); 5] = [
    (SigStatus::Expired, ReasonCode::SigExpired),
    (SigStatus::NotYetValid, ReasonCode::SigNotYetValid),
    (SigStatus::Invalid, ReasonCode::SigInvalid),
    (SigStatus::NoMatchingKey, ReasonCode::NoMatchingKey),
    (
        SigStatus::UnsupportedAlgorithm,
        ReasonCode::UnsupportedAlgorithm,
    ),
];

/// Why an RRset whose RRSIGs gave `results` did not verify.
/// `UnsupportedAlgorithm` comes out only when every RRSIG has an
/// unsupported algorithm.
pub(super) fn sig_failure_code(results: &[SigResult]) -> ReasonCode {
    if results.is_empty() {
        return ReasonCode::NoRrsig;
    }
    SIG_FAILURE_ORDER
        .iter()
        .find(|(status, _)| results.iter().any(|r| r.status == *status))
        .map_or(ReasonCode::SigInvalid, |(_, code)| *code)
}

/// The outcome of checking every RRSIG over one RRset.
#[derive(Debug, Clone)]
pub(super) struct RrsetCheck {
    pub(super) ok: bool,
    /// Why it failed, when not ok.
    pub(super) code: Option<ReasonCode>,
    /// One per RRSIG examined.
    pub(super) sigs: Vec<SigCheck>,
}

impl Verifier {
    /// Verifies (`name`, `rr_type`) in `z`, the zone named `zone_name`,
    /// under `mode` with "any valid" semantics (RFC 4035 §5.3.3), keeping
    /// each RRSIG's outcome. Only the RRSIGs whose signer is `zone_name`
    /// are checked (RFC 4035 §5.3.1): one by another signer is not
    /// listed, and an RRset with no other is [`ReasonCode::NoRrsig`]. When
    /// the check cannot be carried out it is an [`Error::Verifier`]; when
    /// the cause is an unsupported algorithm, `result.reason_code` records
    /// it. Past the limit of `sigs` nothing verifies
    /// ([`ReasonCode::SigCheckLimit`]).
    pub(super) fn check_rrset(
        &self,
        z: &Zone,
        zone_name: &str,
        (name, rr_type): (&str, u16),
        mode: KeyVerifyMode,
        result: &mut ValidationResult,
        sigs: &mut SigChecker,
    ) -> Result<RrsetCheck, Error> {
        let results = sigs.results(z, zone_name, name, rr_type, mode);
        let verified = rrset_verified(results);
        let ok = matches!(verified, Ok(true));
        let mut check = RrsetCheck {
            ok,
            code: (!ok).then(|| sig_failure_code(results)),
            sigs: sig_checks(name, results),
        };
        if sigs.is_exhausted() {
            check.code = Some(ReasonCode::SigCheckLimit);
        }
        self.emit_rrset_check(name, rr_type, &check, verified.is_err());
        match verified {
            Err(e) => {
                if check.code == Some(ReasonCode::UnsupportedAlgorithm) {
                    result.reason_code = check.code;
                }
                Err(Error::Verifier(e.to_string()))
            }
            Ok(_) => Ok(check),
        }
    }
}

/// The terminal outcome of a Bogus hop.
pub(super) fn bogus_outcome(
    at: impl Into<String>,
    reason: impl Into<String>,
    code: Option<ReasonCode>,
) -> HopOutcome {
    HopOutcome {
        verdict: Verdict::Bogus,
        bogus_at: at.into(),
        bogus_reason: reason.into(),
        reason_code: code,
        ..HopOutcome::default()
    }
}
