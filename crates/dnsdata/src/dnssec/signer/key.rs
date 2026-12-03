//! A DNSKEY with its private key: loading, PKCS #8, and signing.

use std::fmt;

use ed25519_dalek::Signer as _;
use rsa::pkcs8::der::pem::{self, LineEnding};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, PrivateKey as RsaPrivateKey};
use sha2::{Digest, Sha256, Sha512};

use super::{Error, key_format, signer_err};
use crate::codec::base64_std;
use crate::dnssec::Dnskey;
use crate::types::{
    ALGO_ECDSAP256SHA256, ALGO_ECDSAP384SHA384, ALGO_ED25519, ALGO_RSASHA256, ALGO_RSASHA512,
    CLASS_IN, TYPE_DNSKEY,
};
use crate::wire::is_fully_qualified;
use crate::zone::ResourceRecord;

/// The Zone Key flag (RFC 4034 §2.1.1).
pub const FLAG_ZONE: u16 = 0x0100;
/// The Secure Entry Point flag (RFC 4034 §2.1.1).
pub const FLAG_SEP: u16 = 0x0001;
/// The flags of a key-signing key (also used for a combined signing
/// key): zone key + secure entry point, 257.
pub const FLAGS_KSK: u16 = FLAG_ZONE | FLAG_SEP;
/// The flags of a zone-signing key, 256.
pub const FLAGS_ZSK: u16 = FLAG_ZONE;

/// The only valid DNSKEY protocol value (RFC 4034 §2.1.2).
pub(super) const DNSKEY_PROTOCOL: u8 = 3;
/// The PEM label of a PKCS #8 private key.
const PEM_LABEL_PKCS8: &str = "PRIVATE KEY";
/// The SEC1 tag of an uncompressed point, dropped from the DNSKEY field
/// (RFC 6605 §4).
const SEC1_TAG_LEN: usize = 1;

/// The DER `DigestInfo` prefixes of RFC 8017 §9.2 note 1.
const DIGEST_INFO_SHA256: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const DIGEST_INFO_SHA512: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// A private key of one of the supported kinds.
#[derive(Clone)]
pub(super) enum PrivateKey {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
    Rsa(Box<RsaPrivateKey>),
}

impl PrivateKey {
    /// The algorithm dnsdata-go infers for the key: 13 / 14 from the
    /// curve, 15 for Ed25519, 8 for RSA.
    fn inferred_algorithm(&self) -> u8 {
        match self {
            Self::P256(_) => ALGO_ECDSAP256SHA256,
            Self::P384(_) => ALGO_ECDSAP384SHA384,
            Self::Ed25519(_) => ALGO_ED25519,
            Self::Rsa(_) => ALGO_RSASHA256,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::P256(_) | Self::P384(_) => "ECDSA",
            Self::Ed25519(_) => "Ed25519",
            Self::Rsa(_) => "RSA",
        }
    }

    /// The DNSKEY public-key field, after checking that the key suits
    /// `algorithm`.
    fn public_key_field(&self, algorithm: u8) -> Result<Vec<u8>, Error> {
        let suits = match self {
            Self::P256(_) => algorithm == ALGO_ECDSAP256SHA256,
            Self::P384(_) => algorithm == ALGO_ECDSAP384SHA384,
            Self::Ed25519(_) => algorithm == ALGO_ED25519,
            Self::Rsa(_) => matches!(algorithm, ALGO_RSASHA256 | ALGO_RSASHA512),
        };
        if !suits {
            return Err(key_format(format!(
                "{} key does not suit algorithm {algorithm}",
                self.kind()
            )));
        }
        Ok(match self {
            Self::P256(k) => {
                k.verifying_key().to_sec1_point(false).as_bytes()[SEC1_TAG_LEN..].to_vec()
            }
            Self::P384(k) => {
                k.verifying_key().to_sec1_point(false).as_bytes()[SEC1_TAG_LEN..].to_vec()
            }
            Self::Ed25519(k) => k.verifying_key().to_bytes().to_vec(),
            Self::Rsa(k) => rsa_public_key_field(k),
        })
    }

    /// Signs `data` for `algorithm` (dnsdata-go `DNSKey.Sign`), without a
    /// random source.
    fn sign(&self, algorithm: u8, data: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::P256(k) => {
                let sig: p256::ecdsa::Signature = k.sign(data);
                Ok(sig.to_bytes().to_vec())
            }
            Self::P384(k) => {
                let sig: p384::ecdsa::Signature = k.sign(data);
                Ok(sig.to_bytes().to_vec())
            }
            Self::Ed25519(k) => Ok(k.sign(data).to_bytes().to_vec()),
            Self::Rsa(k) => {
                let (digest, prefix): (Vec<u8>, &[u8]) = if algorithm == ALGO_RSASHA512 {
                    (Sha512::digest(data).to_vec(), DIGEST_INFO_SHA512)
                } else {
                    (Sha256::digest(data).to_vec(), DIGEST_INFO_SHA256)
                };
                let scheme = Pkcs1v15Sign {
                    hash_len: Some(digest.len()),
                    prefix: prefix.into(),
                };
                k.sign(scheme, &digest)
                    .map_err(|e| signer_err(format!("RSA sign: {e}")))
            }
        }
    }

    /// The key as PKCS #8 DER.
    fn pkcs8_der(&self) -> Result<Vec<u8>, Error> {
        let doc = match self {
            Self::P256(k) => k.to_pkcs8_der(),
            Self::P384(k) => k.to_pkcs8_der(),
            Self::Ed25519(k) => k.to_pkcs8_der(),
            Self::Rsa(k) => k.to_pkcs8_der(),
        };
        doc.map(|d| d.as_bytes().to_vec())
            .map_err(|e| key_format(format!("PKCS#8: {e}")))
    }

    /// Decodes PKCS #8 DER holding an Ed25519, ECDSA P-256 / P-384 or RSA
    /// key (Go `x509.ParsePKCS8PrivateKey`).
    fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        if let Ok(k) = ed25519_dalek::SigningKey::from_pkcs8_der(der) {
            return Ok(Self::Ed25519(k));
        }
        if let Ok(k) = p256::ecdsa::SigningKey::from_pkcs8_der(der) {
            return Ok(Self::P256(k));
        }
        if let Ok(k) = p384::ecdsa::SigningKey::from_pkcs8_der(der) {
            return Ok(Self::P384(k));
        }
        RsaPrivateKey::from_pkcs8_der(der)
            .map(|k| Self::Rsa(Box::new(k)))
            .map_err(|e| key_format(format!("PKCS#8: {e}")))
    }
}

/// An RSA public key in the DNSKEY form of RFC 3110 §2: the exponent
/// length (one octet, or a zero octet and two), the exponent, the
/// modulus.
fn rsa_public_key_field(k: &RsaPrivateKey) -> Vec<u8> {
    let e = k.e_bytes();
    let mut out = Vec::with_capacity(3 + e.len() + k.size());
    match u8::try_from(e.len()) {
        Ok(n) => out.push(n),
        Err(_) => {
            out.push(0);
            // An exponent longer than 65535 octets cannot occur.
            out.extend_from_slice(&(e.len() as u16).to_be_bytes());
        }
    }
    out.extend_from_slice(&e);
    out.extend_from_slice(&k.n_bytes());
    out
}

/// A DNSKEY together with its private key.
///
/// The accessors describe the public DNSKEY; the private key is only
/// reachable through [`Key::pkcs8_pem`] and signing. `Debug` does not
/// show it.
#[derive(Clone)]
pub struct Key {
    owner: String,
    flags: u16,
    algorithm: u8,
    public_key: Vec<u8>,
    private: PrivateKey,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("owner", &self.owner)
            .field("flags", &self.flags)
            .field("algorithm", &self.algorithm)
            .field("key_tag", &self.key_tag())
            .finish_non_exhaustive()
    }
}

impl Key {
    /// Wraps a private key (dnsdata-go `NewKey`). `algorithm` 0 infers it
    /// from the key.
    pub(super) fn new(
        owner: &str,
        flags: u16,
        algorithm: u8,
        private: PrivateKey,
    ) -> Result<Self, Error> {
        // `example\.` is relative (UF-014)
        if !is_fully_qualified(owner) {
            return Err(signer_err(format!(
                "owner {owner:?} is not fully qualified"
            )));
        }
        let algorithm = if algorithm == 0 {
            private.inferred_algorithm()
        } else {
            algorithm
        };
        let public_key = private.public_key_field(algorithm)?;
        Ok(Self {
            owner: owner.to_owned(),
            flags,
            algorithm,
            public_key,
            private,
        })
    }

    /// The zone apex the key belongs to, fully qualified.
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// The DNSKEY flags.
    pub fn flags(&self) -> u16 {
        self.flags
    }

    /// The DNSSEC algorithm number.
    pub fn algorithm(&self) -> u8 {
        self.algorithm
    }

    /// The DNSKEY public-key field (RFC 3110 / 6605 / 8080 encoding).
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Whether the secure-entry-point flag is set.
    pub fn is_ksk(&self) -> bool {
        self.flags & FLAG_SEP != 0
    }

    /// The key as a [`Dnskey`] owned by the key's owner.
    pub fn dnskey(&self) -> Dnskey {
        Dnskey::new(
            self.owner.clone(),
            self.flags,
            DNSKEY_PROTOCOL,
            self.algorithm,
            self.public_key.clone(),
        )
    }

    /// The RFC 4034 Appendix B key tag.
    pub fn key_tag(&self) -> u16 {
        self.dnskey().key_tag
    }

    /// The DNSKEY presentation value `<flags> 3 <algorithm> <base64 key>`.
    pub fn dnskey_value(&self) -> String {
        format!(
            "{} {DNSKEY_PROTOCOL} {} {}",
            self.flags,
            self.algorithm,
            base64_std(&self.public_key)
        )
    }

    /// A DNSKEY record for the key at its owner.
    pub fn dnskey_record(&self, ttl: u32) -> ResourceRecord {
        ResourceRecord::new(
            self.owner.clone(),
            ttl,
            CLASS_IN,
            TYPE_DNSKEY,
            self.dnskey_value(),
        )
    }

    /// The private key as a PEM-encoded PKCS #8 block, so a key can be
    /// stored and loaded again with [`parse_pkcs8_pem`].
    pub fn pkcs8_pem(&self) -> Result<String, Error> {
        let der = self.private.pkcs8_der()?;
        pem::encode_string(PEM_LABEL_PKCS8, LineEnding::LF, &der)
            .map_err(|e| key_format(format!("PEM: {e}")))
    }

    /// The private key as PKCS #8 DER, the form [`parse_pkcs8_der`] reads.
    pub fn pkcs8_der(&self) -> Result<Vec<u8>, Error> {
        self.private.pkcs8_der()
    }

    /// Signs `data` with the private key under the key's algorithm
    /// (dnsdata-go `DNSKey.Sign`): PKCS #1 v1.5 for RSA, `r || s` for
    /// ECDSA, the 64-octet form for Ed25519. [`Key::dnskey`]'s
    /// [`Dnskey::verify`] checks the result.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.private.sign(self.algorithm, data)
    }
}

/// Wraps a PKCS #8 DER private key (Ed25519, ECDSA P-256 / P-384, or RSA)
/// as a [`Key`] for `owner`: the counterpart of dnsdata-go `NewKey`, which
/// takes a Go `crypto.PrivateKey`. `algorithm` 0 infers it from the key:
/// 13 / 14 from the curve, 15 for Ed25519, 8 for RSA. A key that does not
/// suit `algorithm` is a key-format error; an owner that is not fully
/// qualified is a signer error.
pub fn parse_pkcs8_der(owner: &str, flags: u16, algorithm: u8, der: &[u8]) -> Result<Key, Error> {
    Key::new(owner, flags, algorithm, PrivateKey::from_pkcs8_der(der)?)
}

/// Loads a PEM-encoded PKCS #8 private key (Ed25519, ECDSA P-256 /
/// P-384, or RSA). `algorithm` 0 infers it from the key: 13 / 14 from the
/// curve, 15 for Ed25519, 8 for RSA.
pub fn parse_pkcs8_pem(
    owner: &str,
    flags: u16,
    algorithm: u8,
    pem_text: &[u8],
) -> Result<Key, Error> {
    let trimmed = pem_text.trim_ascii();
    let (label, der) = pem::decode_vec(trimmed)
        .map_err(|_| key_format(format!("no {PEM_LABEL_PKCS8:?} PEM block")))?;
    if label != PEM_LABEL_PKCS8 {
        return Err(key_format(format!("no {PEM_LABEL_PKCS8:?} PEM block")));
    }
    parse_pkcs8_der(owner, flags, algorithm, &der)
}

/// The modulus size [`generate_key`] uses for RSA algorithms.
#[cfg(all(feature = "keygen", not(target_arch = "wasm32")))]
const RSA_KEY_BITS: usize = 2048;
/// How many random scalars [`generate_key`] draws before giving up (each
/// fails with probability below 2^-32).
#[cfg(all(feature = "keygen", not(target_arch = "wasm32")))]
const MAX_SCALAR_ATTEMPTS: usize = 8;

/// Creates a fresh key for `owner`. Supported algorithms: 13 (ECDSA
/// P-256), 14 (ECDSA P-384), 15 (Ed25519), 8 and 10 (RSA, 2048-bit
/// modulus). Randomness comes from the operating system; for reproducible
/// keys load a fixed one with [`parse_pkcs8_pem`] or
/// [`super::parse_bind_private`].
///
/// Needs the `keygen` feature, which is not available on wasm32.
#[cfg(all(feature = "keygen", not(target_arch = "wasm32")))]
pub fn generate_key(owner: &str, algorithm: u8, flags: u16) -> Result<Key, Error> {
    let private = match algorithm {
        ALGO_ECDSAP256SHA256 => PrivateKey::P256(random_scalar(32, |b| {
            p256::ecdsa::SigningKey::from_slice(b).ok()
        })?),
        ALGO_ECDSAP384SHA384 => PrivateKey::P384(random_scalar(48, |b| {
            p384::ecdsa::SigningKey::from_slice(b).ok()
        })?),
        ALGO_ED25519 => {
            let mut seed = [0u8; ed25519_dalek::SECRET_KEY_LENGTH];
            fill_random(&mut seed)?;
            PrivateKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&seed))
        }
        ALGO_RSASHA256 | ALGO_RSASHA512 => {
            let key = RsaPrivateKey::new(&mut getrandom::SysRng, RSA_KEY_BITS)
                .map_err(|e| signer_err(format!("generate: {e}")))?;
            PrivateKey::Rsa(Box::new(key))
        }
        _ => {
            return Err(Error::UnsupportedAlgorithm(format!(
                "generate algorithm {algorithm}"
            )));
        }
    };
    Key::new(owner, flags, algorithm, private)
}

#[cfg(all(feature = "keygen", not(target_arch = "wasm32")))]
fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|e| signer_err(format!("generate: {e}")))
}

/// A signing key from a random scalar of `len` octets, drawn again when
/// it is not a valid scalar.
#[cfg(all(feature = "keygen", not(target_arch = "wasm32")))]
fn random_scalar<K>(len: usize, make: impl Fn(&[u8]) -> Option<K>) -> Result<K, Error> {
    let mut buf = vec![0u8; len];
    for _ in 0..MAX_SCALAR_ATTEMPTS {
        fill_random(&mut buf)?;
        if let Some(k) = make(&buf) {
            return Ok(k);
        }
    }
    Err(signer_err("generate: no valid scalar drawn"))
}
