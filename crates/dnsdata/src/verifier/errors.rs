//! The errors of the verifier.

use std::fmt;

use super::{ReasonCode, Verdict};

/// An error of the verifier. dnsdata-go's sentinel errors map to the
/// variants and the `is_*` methods (`errors.Is(err, ErrSigExpired)` is
/// `err.is_sig_expired()`).
///
/// They reach the caller in two ways:
///
/// - Returned by [`super::VerifierBuilder::build`] or
///   [`super::Verifier::validate`] when no verdict could be formed:
///   [`Error::Config`], [`Error::InvalidQName`], [`Error::Resolver`],
///   [`Error::ChainTimeout`], [`Error::Verifier`].
/// - As [`Error::Failure`] from [`super::ValidationResult::err`] when the
///   verdict is a classified failure (Bogus, Insecure, or the
///   Indeterminate of an unsupported algorithm). `validate` itself never
///   returns it: Bogus and Insecure are verdicts, not errors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The builder's options are inconsistent (e.g. no resolver).
    Config(String),
    /// The query name is empty or otherwise rejected.
    InvalidQName(String),
    /// The resolver reported an error, or a response with an RCODE other
    /// than NOERROR and NXDOMAIN.
    Resolver(String),
    /// The resolver timed out or was cancelled before the walk finished.
    ChainTimeout(String),
    /// A check could not be carried out (a record that does not encode,
    /// an unsupported algorithm on every signature, …).
    Verifier(String),
    /// The classified failure of a verdict.
    Failure(Failure),
}

/// The failure a [`super::ValidationResult`] reports: its verdict, reason
/// code, and where and why it failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The verdict (Bogus, Insecure, or Indeterminate).
    pub verdict: Verdict,
    /// The machine-readable cause.
    pub code: ReasonCode,
    /// `"<code> at <zone>: <reason>"`.
    pub detail: String,
}

impl Error {
    fn code(&self) -> Option<ReasonCode> {
        match self {
            Self::Failure(f) => Some(f.code),
            _ => None,
        }
    }

    /// dnsdata-go `ErrConfig`.
    pub fn is_config(&self) -> bool {
        matches!(self, Self::Config(_))
    }

    /// dnsdata-go `ErrInvalidQName`.
    pub fn is_invalid_qname(&self) -> bool {
        matches!(self, Self::InvalidQName(_))
    }

    /// dnsdata-go `ErrResolver`.
    pub fn is_resolver(&self) -> bool {
        matches!(self, Self::Resolver(_))
    }

    /// dnsdata-go `ErrChainTimeout`.
    pub fn is_chain_timeout(&self) -> bool {
        matches!(self, Self::ChainTimeout(_))
    }

    /// dnsdata-go `ErrVerifier`.
    pub fn is_verifier(&self) -> bool {
        matches!(self, Self::Verifier(_))
    }

    /// dnsdata-go `ErrBogus`: the failure of a Bogus verdict.
    pub fn is_bogus(&self) -> bool {
        matches!(self, Self::Failure(f) if f.verdict == Verdict::Bogus)
    }

    /// dnsdata-go `ErrNoDS`: an insecure delegation
    /// ([`ReasonCode::NoDs`], [`ReasonCode::OptOut`],
    /// [`ReasonCode::DsUnsupported`]).
    pub fn is_no_ds(&self) -> bool {
        matches!(
            self.code(),
            Some(ReasonCode::NoDs | ReasonCode::OptOut | ReasonCode::DsUnsupported)
        )
    }

    /// dnsdata-go `ErrNoDNSKEY` ([`ReasonCode::NoDnskey`]).
    pub fn is_no_dnskey(&self) -> bool {
        self.code() == Some(ReasonCode::NoDnskey)
    }

    /// dnsdata-go `ErrTrustAnchorMismatch`
    /// ([`ReasonCode::TrustAnchorMismatch`]).
    pub fn is_trust_anchor_mismatch(&self) -> bool {
        self.code() == Some(ReasonCode::TrustAnchorMismatch)
    }

    /// dnsdata-go `ErrDSMismatch` ([`ReasonCode::DsMismatch`]).
    pub fn is_ds_mismatch(&self) -> bool {
        self.code() == Some(ReasonCode::DsMismatch)
    }

    /// dnsdata-go `ErrSigExpired`: [`ReasonCode::SigExpired`] or
    /// [`ReasonCode::SigNotYetValid`].
    pub fn is_sig_expired(&self) -> bool {
        matches!(
            self.code(),
            Some(ReasonCode::SigExpired | ReasonCode::SigNotYetValid)
        )
    }

    /// dnsdata-go `ErrSigInvalid`: [`ReasonCode::SigInvalid`],
    /// [`ReasonCode::NoMatchingKey`] or [`ReasonCode::NoRrsig`].
    pub fn is_sig_invalid(&self) -> bool {
        matches!(
            self.code(),
            Some(ReasonCode::SigInvalid | ReasonCode::NoMatchingKey | ReasonCode::NoRrsig)
        )
    }

    /// dnsdata-go `ErrUnsupportedAlgo`
    /// ([`ReasonCode::UnsupportedAlgorithm`]).
    pub fn is_unsupported_algorithm(&self) -> bool {
        self.code() == Some(ReasonCode::UnsupportedAlgorithm)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(m) => write!(f, "verifier: invalid configuration: {m}"),
            Self::InvalidQName(m) => write!(f, "verifier: invalid qname: {m}"),
            Self::Resolver(m) => write!(f, "verifier: resolver error: {m}"),
            Self::ChainTimeout(m) => write!(f, "verifier: chain walk timed out: {m}"),
            Self::Verifier(m) => write!(f, "verifier error: {m}"),
            Self::Failure(x) => x.fmt(f),
        }
    }
}

impl fmt::Display for Failure {
    /// As dnsdata-go's `Result.Err()` text: `"verifier: bogus: "` for a
    /// Bogus verdict, then the code's sentinel text when it has one, then
    /// the detail.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sentinel = self.code.sentinel_text();
        if self.verdict == Verdict::Bogus || sentinel.is_none() {
            f.write_str("verifier: bogus: ")?;
        }
        if let Some(s) = sentinel {
            write!(f, "{s}: ")?;
        }
        f.write_str(&self.detail)
    }
}

impl std::error::Error for Error {}

/// A validation that formed no verdict: the error, and the result
/// gathered until then (dnsdata-go's `Validate` returns both). `result`
/// is `None` when the query was rejected before the walk began
/// ([`Error::InvalidQName`]). When every signature over an RRset used an
/// unsupported algorithm, `error` is an [`Error::Verifier`] and `result`
/// is Indeterminate with [`ReasonCode::UnsupportedAlgorithm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateError {
    /// Why no verdict was formed.
    pub error: Error,
    /// The result gathered until then.
    pub result: Option<Box<super::ValidationResult>>,
}

impl fmt::Display for ValidateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for ValidateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl From<ValidateError> for Error {
    fn from(e: ValidateError) -> Self {
        e.error
    }
}
