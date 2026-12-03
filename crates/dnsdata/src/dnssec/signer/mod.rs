//! Building DNSSEC-signed zones: key loading (and, with the `keygen`
//! feature, generation), DS and trust-anchor derivation, NSEC and NSEC3
//! chains, and whole-zone signing.
//!
//! Mirrors dnsdata-go's `dnssec/signer` package. Everything is in memory.
//! Nothing here reads the clock (inception and expiration are always
//! supplied by the caller, so expired or not-yet-valid signatures can be
//! produced on purpose), writes files, or keeps global state.
//!
//! Signing needs no random source: ECDSA uses RFC 6979 deterministic
//! nonces, Ed25519 is deterministic, and RSA uses PKCS #1 v1.5. Only
//! [`generate_key`] draws random numbers, so it sits behind the `keygen`
//! feature, which is off by default and not available on wasm32. Because
//! of RFC 6979 an ECDSA signature differs from dnsdata-go's (which signs
//! with random nonces) but verifies the same way; Ed25519 and RSA
//! signatures are byte-for-byte the same.
//!
//! Differences of shape from Go: the record handlers are installed in a
//! registry the signer builds for itself (there is no process-wide one);
//! a [`Key`] is read through accessors; dnsdata-go's `NewKey`, which wraps
//! a Go `crypto.PrivateKey`, is [`parse_pkcs8_der`] here (or load keys
//! with [`parse_bind_private`] or [`parse_pkcs8_pem`]). A [`Key`] also
//! stands for dnsdata-go's `DNSKey` with `SetPrivateKey`: [`Key::sign`]
//! signs, [`Key::dnskey`] is the public [`crate::dnssec::Dnskey`]. One
//! RRset is signed with [`crate::dnssec::Zone::sign_rr`].

mod bind;
mod ds;
mod key;
mod nsec;
mod nsec3;
mod sign;

use std::fmt;

use crate::zone::Registry;
use crate::{dnssec, zone};

pub use bind::parse_bind_private;
pub use ds::{DIGEST_SHA256, DIGEST_SHA384, root_anchors};
#[cfg(all(feature = "keygen", not(target_arch = "wasm32")))]
pub use key::generate_key;
pub use key::{FLAG_SEP, FLAG_ZONE, FLAGS_KSK, FLAGS_ZSK, Key, parse_pkcs8_der, parse_pkcs8_pem};
pub use nsec::build_nsec;
pub use nsec3::{Nsec3Options, build_nsec3};
pub use sign::{Options, sign_zone};

/// Errors returned by [`crate::dnssec::signer`]. The variants stand for
/// the sentinel errors of dnsdata-go's `dnssec/signer` package; use the
/// `is_*` methods where Go code would use `errors.Is`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A signer error (Go `ErrSigner`): bad arguments, a record outside
    /// the zone, an RRset that cannot be signed.
    Signer(String),
    /// A private key that cannot be parsed or does not suit the declared
    /// algorithm (Go `ErrKeyFormat`, which wraps `ErrSigner`).
    KeyFormat(String),
    /// An algorithm or DS digest type the signer does not produce (Go
    /// `ErrUnsupportedAlgorithm`, shared with [`crate::dnssec`]).
    UnsupportedAlgorithm(String),
    /// An error from [`crate::dnssec`] (the digest target of an RRset).
    Dnssec(dnssec::Error),
    /// An error from [`crate::zone`] (a record that does not encode).
    Zone(zone::Error),
}

impl Error {
    /// Whether this is a signer error, a key-format error included (Go
    /// `errors.Is(err, ErrSigner)`).
    pub fn is_signer(&self) -> bool {
        matches!(self, Self::Signer(_) | Self::KeyFormat(_))
    }

    /// Whether this is a key-format error (Go `ErrKeyFormat`).
    pub fn is_key_format(&self) -> bool {
        matches!(self, Self::KeyFormat(_))
    }

    /// Whether this is an unsupported-algorithm error, the one of
    /// [`crate::dnssec`] included (Go `ErrUnsupportedAlgorithm`).
    pub fn is_unsupported_algorithm(&self) -> bool {
        match self {
            Self::UnsupportedAlgorithm(_) => true,
            Self::Dnssec(e) => e.is_unsupported_algorithm(),
            _ => false,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signer(d) => write!(f, "dnssec signer: {d}"),
            Self::KeyFormat(d) => write!(f, "dnssec signer: key format: {d}"),
            Self::UnsupportedAlgorithm(d) => write!(f, "unsupported dnssec algorithm: {d}"),
            Self::Dnssec(e) => e.fmt(f),
            Self::Zone(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Dnssec(e) => Some(e),
            Self::Zone(e) => Some(e),
            _ => None,
        }
    }
}

impl From<dnssec::Error> for Error {
    fn from(e: dnssec::Error) -> Self {
        Self::Dnssec(e)
    }
}

impl From<zone::Error> for Error {
    fn from(e: zone::Error) -> Self {
        Self::Zone(e)
    }
}

/// A signer error.
fn signer_err(detail: impl Into<String>) -> Error {
    Error::Signer(detail.into())
}

/// A key-format error.
fn key_format(detail: impl Into<String>) -> Error {
    Error::KeyFormat(detail.into())
}

/// The registry the signer reads records through: the zone and the
/// DNSSEC handlers, so every record type it meets can be encoded (Go
/// `registerHandlers`).
fn registry() -> Registry {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    reg
}
