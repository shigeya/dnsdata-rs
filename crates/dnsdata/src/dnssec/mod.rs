//! DNSSEC records and their checks: DNSKEY, DS, RRSIG, NSEC, NSEC3 and
//! NSEC3PARAM handlers, signature verification (RSA, ECDSA P-256 / P-384,
//! Ed25519), DS digests, NSEC3 hashing, the RFC 4034 §6.2 digest target,
//! key-mode checks over a [`Zone`] and its parent, the root trust
//! anchors, and in `signer` (the default `signer` feature) whole-zone
//! signing.
//!
//! Mirrors dnsdata-go's `dnssec` package. Signing is deterministic
//! (RFC 6979 ECDSA, Ed25519, RSA PKCS#1 v1.5), so nothing here needs a
//! random source except key generation, which is behind the native-only
//! `keygen` feature. Other differences of shape: the handlers are installed in a caller-owned [`Registry`]
//! ([`Registry::register_dnssec_handlers`]) rather than a process-wide
//! one; the [`Zone`] owns its registry and holds its parent as an `Arc`;
//! the caller passes a clock as a function rather than the crate reading
//! the system time. Verdicts and wire output are the same as the Go
//! sibling's.
//!
//! [`Registry`]: crate::zone::Registry
//! [`Registry::register_dnssec_handlers`]: crate::zone::Registry::register_dnssec_handlers

mod anchors;
mod canon;
mod crypto;
mod dnskey;
mod ds;
mod error;
mod handlers;
mod nsec;
mod nsec3;
mod p256_verify;
mod rrsig;
mod sigcheck;
#[cfg(feature = "signer")]
pub mod signer;
mod verified_signatures;
mod zone;

pub use crate::zone::compare_canonical_names;
pub use anchors::{
    AnchorDnskey, AnchorDs, RootAnchors, builtin_root_anchors, read_anchors, write_anchors,
};
pub(crate) use canon::rrsig_label_count;
pub(crate) use canon::wildcard_at;
pub use canon::{equal_canonical_names, label_count, last_n_labels};
pub use crypto::supports_algorithm;
pub use dnskey::Dnskey;
pub use ds::{DIGEST_SHA1, DIGEST_SHA256, DIGEST_SHA384, Ds, supports_digest_type};
pub use error::Error;
pub use nsec::{Nsec, decode_bitmap};
pub use nsec3::{NSEC3_HASH_SHA1, Nsec3, Nsec3Param, compute_nsec3_hash, owner_hash_from_name};
pub use rrsig::Rrsig;
pub(crate) use sigcheck::serial_sub;
pub use sigcheck::{SigResult, SigStatus, rrset_verified};
pub use verified_signatures::VerifiedSignatures;
pub use zone::{Clock, KeyVerifyMode, Zone};
