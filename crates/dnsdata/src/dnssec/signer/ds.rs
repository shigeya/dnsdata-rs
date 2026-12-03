//! DS records and trust anchors for a key.

use sha2::{Digest, Sha256, Sha384};

use super::key::Key;
use super::{Error, signer_err};
use crate::codec::{hex_lower, hex_upper};
use crate::dnssec::{AnchorDs, RootAnchors};

/// DS digest type SHA-256 (RFC 4509), one of the two the signer
/// produces. SHA-1 (type 1) is deliberately not offered.
pub use crate::dnssec::DIGEST_SHA256;
/// DS digest type SHA-384 (RFC 6605).
pub use crate::dnssec::DIGEST_SHA384;

/// The producer named in [`RootAnchors::source`].
const ANCHORS_SOURCE: &str = "dnsdata-rs/dnssec/signer";

impl Key {
    /// The RFC 4034 §5.1.4 digest of the key's DNSKEY: H(owner || flags
    /// || protocol || algorithm || public key).
    fn ds_digest(&self, digest_type: u8) -> Result<Vec<u8>, Error> {
        let input = self
            .dnskey()
            .ds_digest_data()
            .map_err(|e| signer_err(format!("owner {:?}: {e}", self.owner())))?;
        match digest_type {
            DIGEST_SHA256 => Ok(Sha256::digest(&input).to_vec()),
            DIGEST_SHA384 => Ok(Sha384::digest(&input).to_vec()),
            t => Err(Error::UnsupportedAlgorithm(format!("DS digest type {t}"))),
        }
    }

    /// The DS presentation value for the key, `<key tag> <algorithm>
    /// <digest type> <hex digest>`, for digest type 2 (SHA-256) or 4
    /// (SHA-384). Place it at the key's owner in the parent zone.
    pub fn ds(&self, digest_type: u8) -> Result<String, Error> {
        let digest = self.ds_digest(digest_type)?;
        Ok(format!(
            "{} {} {digest_type} {}",
            self.key_tag(),
            self.algorithm(),
            hex_lower(&digest)
        ))
    }

    /// The key's DS in the trust-anchor form the verifier takes
    /// ([`AnchorDs`], digest in upper-case hex).
    pub fn anchor_ds(&self, digest_type: u8) -> Result<AnchorDs, Error> {
        let digest = self.ds_digest(digest_type)?;
        Ok(AnchorDs {
            key_tag: self.key_tag(),
            algorithm: self.algorithm(),
            digest_type,
            digest: hex_upper(&digest),
        })
    }
}

/// Trust anchors for a self-made root: one SHA-256 DS per KSK among
/// `keys`. Pass the result to the verifier's trust anchors to validate a
/// hierarchy signed under that root. Every key must be owned by `.`;
/// ZSKs are skipped.
pub fn root_anchors(keys: &[Key]) -> Result<RootAnchors, Error> {
    let mut ds = Vec::new();
    for k in keys {
        if k.owner() != "." {
            return Err(signer_err(format!(
                "RootAnchors: key owner {:?} is not the root",
                k.owner()
            )));
        }
        if k.is_ksk() {
            ds.push(k.anchor_ds(DIGEST_SHA256)?);
        }
    }
    if ds.is_empty() {
        return Err(signer_err("RootAnchors: no KSK among the keys"));
    }
    Ok(RootAnchors {
        last_updated: String::new(),
        source: ANCHORS_SOURCE.to_owned(),
        ds: Some(ds),
        dnskeys: None,
    })
}
