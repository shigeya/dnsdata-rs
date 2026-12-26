//! The verdict of a validation.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The outcome of DNSSEC chain validation: the four states of RFC 4033
/// §5, with two secure-negative states so a caller can tell "secure
/// absence of data" from "could not classify".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Verdict {
    /// Validation could not be completed (network failure, malformed
    /// response, unsupported algorithm with no fallback). It says nothing
    /// about the security status of the data.
    #[default]
    Indeterminate,
    /// A complete chain of signatures verified from a trust anchor to the
    /// requested RRset.
    Secure,
    /// The chain reached a signed zone, the name exists, the type does
    /// not, and a valid NSEC / NSEC3 proof says so (RFC 4035 §5.4,
    /// RFC 5155 §8.5).
    SecureNoData,
    /// The chain reached a signed zone and a valid NSEC / NSEC3 proof,
    /// including the wildcard proof, says the name does not exist
    /// (RFC 4035 §5.4, RFC 5155 §8.4).
    SecureNxDomain,
    /// The chain reached a zone proven unsigned (an NSEC / NSEC3 proof of
    /// no DS at its parent). It is also the verdict when a proof leaves
    /// open whether there is such a zone (NSEC3 Opt-Out,
    /// [`super::ReasonCode::OptOut`]).
    Insecure,
    /// Signatures or chain links were present but failed validation.
    Bogus,
}

impl Verdict {
    /// The lower-case mnemonic written in JSON: `"secure"`,
    /// `"secure-nodata"`, `"secure-nxdomain"`, `"insecure"`, `"bogus"` or
    /// `"indeterminate"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Indeterminate => "indeterminate",
            Self::Secure => "secure",
            Self::SecureNoData => "secure-nodata",
            Self::SecureNxDomain => "secure-nxdomain",
            Self::Insecure => "insecure",
            Self::Bogus => "bogus",
        }
    }

    /// Parses a mnemonic. An unknown one is [`Verdict::Indeterminate`],
    /// so a reader does not fail on a verdict a newer writer added.
    pub fn from_mnemonic(s: &str) -> Self {
        match s {
            "secure" => Self::Secure,
            "secure-nodata" => Self::SecureNoData,
            "secure-nxdomain" => Self::SecureNxDomain,
            "insecure" => Self::Insecure,
            "bogus" => Self::Bogus,
            _ => Self::Indeterminate,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Verdict {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Verdict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(Self::from_mnemonic(&s))
    }
}

/// Merges a hop's verdict into the running total, worst first:
///
/// `Secure < SecureNoData ~ SecureNxDomain < Indeterminate < Insecure < Bogus`
///
/// The secure-negative verdicts count as secure; the more specific of two
/// secure verdicts is kept (a redirect that ends at a NODATA says so).
pub(super) fn combine_verdicts(a: Verdict, b: Verdict) -> Verdict {
    use Verdict::*;
    if a == Bogus || b == Bogus {
        return Bogus;
    }
    if a == Insecure || b == Insecure {
        return Insecure;
    }
    if a == Indeterminate || b == Indeterminate {
        return Indeterminate;
    }
    if b == Secure { a } else { b }
}
