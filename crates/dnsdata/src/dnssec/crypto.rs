//! Signature verification for the DNSSEC algorithms (nothing here needs
//! a random source; signing is in [`super::signer`]).
//!
//! The outcome follows dnsdata-go's `DNSKey.Verify`: `Err` when the key
//! data or the signature does not fit the algorithm in a way Go reports
//! as an error, `Ok(false)` when Go's crypto rejects the key or the
//! signature without an error (a point not on the curve, an RSA modulus
//! Go refuses, a signature that does not verify).

// The `signature` crate's trait, which the ECDSA keys implement too.
use ed25519_dalek::Verifier as _;
use rsa::{BoxedUint, Pkcs1v15Sign, PublicKey as RsaPublicKey};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha512};

use super::Error;
use crate::types::{
    ALGO_ECDSAP256SHA256, ALGO_ECDSAP384SHA384, ALGO_ED25519, ALGO_RSASHA1, ALGO_RSASHA1NSEC3SHA1,
    ALGO_RSASHA256, ALGO_RSASHA512,
};

/// The length of an Ed25519 public key and of its signature.
const ED25519_KEY_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;
/// The coordinate length of P-256 and of P-384.
const P256_COORD_LEN: usize = 32;
const P384_COORD_LEN: usize = 48;
/// The SEC1 tag of an uncompressed point.
const SEC1_UNCOMPRESSED: u8 = 0x04;
/// The shortest RFC 3110 key: exponent length, exponent, modulus.
const RSA_MIN_KEY_DATA: usize = 3;
/// The smallest public exponent dnsdata-go accepts.
const RSA_MIN_EXPONENT: u64 = 3;
/// The largest RSA modulus in DNSSEC (RFC 3110 §2, RFC 5702 §2). A
/// signature under a larger key is not checked: it would take long.
const RSA_MAX_MODULUS_BITS: usize = 4096;
/// Go's crypto/rsa: the smallest modulus it verifies with, and the largest
/// exponent (`1<<31 - 1`); an even exponent is refused too.
const RSA_MIN_MODULUS_BITS: usize = 1024;
const RSA_MAX_EXPONENT: u64 = (1 << 31) - 1;
/// The most octets of an exponent that fit in a u64.
const U64_OCTETS: usize = 8;

/// The DER `DigestInfo` prefixes of RFC 8017 §9.2 note 1.
const DIGEST_INFO_SHA1: &[u8] = &[
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];
const DIGEST_INFO_SHA256: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const DIGEST_INFO_SHA512: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// Whether signatures of the DNSSEC `algorithm` can be verified here
/// (dnsdata-go `SupportsAlgorithm`): the algorithms `verify` handles.
pub fn supports_algorithm(algorithm: u8) -> bool {
    matches!(
        algorithm,
        ALGO_ED25519
            | ALGO_ECDSAP256SHA256
            | ALGO_ECDSAP384SHA384
            | ALGO_RSASHA1
            | ALGO_RSASHA1NSEC3SHA1
            | ALGO_RSASHA256
            | ALGO_RSASHA512
    )
}

/// Verifies `signature` over `data` under the DNSKEY key field
/// `key_data` of `algorithm`.
pub(super) fn verify(
    algorithm: u8,
    key_data: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Result<bool, Error> {
    match algorithm {
        ALGO_ED25519 => verify_ed25519(key_data, data, signature),
        ALGO_ECDSAP256SHA256 | ALGO_ECDSAP384SHA384 => {
            verify_ecdsa(algorithm, key_data, data, signature)
        }
        ALGO_RSASHA1 | ALGO_RSASHA1NSEC3SHA1 | ALGO_RSASHA256 | ALGO_RSASHA512 => {
            verify_rsa(algorithm, key_data, data, signature)
        }
        _ => Err(Error::UnsupportedAlgorithm(format!(
            "algorithm {algorithm}"
        ))),
    }
}

fn verify_ed25519(key_data: &[u8], data: &[u8], signature: &[u8]) -> Result<bool, Error> {
    let key: &[u8; ED25519_KEY_LEN] = key_data.try_into().map_err(|_| {
        Error::InvalidKey(format!(
            "Ed25519 expects {ED25519_KEY_LEN} bytes, got {}",
            key_data.len()
        ))
    })?;
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(key) else {
        return Ok(false);
    };
    let Ok(sig) = <&[u8; ED25519_SIG_LEN]>::try_from(signature) else {
        return Ok(false);
    };
    let sig = ed25519_dalek::Signature::from_bytes(sig);
    Ok(key.verify(data, &sig).is_ok())
}

fn verify_ecdsa(
    algorithm: u8,
    key_data: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Result<bool, Error> {
    let coord_len = if algorithm == ALGO_ECDSAP256SHA256 {
        P256_COORD_LEN
    } else {
        P384_COORD_LEN
    };
    if key_data.len() != coord_len * 2 {
        return Err(Error::InvalidKey(format!(
            "ECDSA key length {}, want {}",
            key_data.len(),
            coord_len * 2
        )));
    }
    if signature.len() != coord_len * 2 {
        return Err(Error::InvalidSignature(format!(
            "ECDSA signature length {}, want {}",
            signature.len(),
            coord_len * 2
        )));
    }
    let mut point = Vec::with_capacity(1 + key_data.len());
    point.push(SEC1_UNCOMPRESSED);
    point.extend_from_slice(key_data);
    let ok = if algorithm == ALGO_ECDSAP256SHA256 {
        let (Ok(key), Ok(sig)) = (
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&point),
            p256::ecdsa::Signature::from_slice(signature),
        ) else {
            return Ok(false);
        };
        key.verify(data, &sig).is_ok()
    } else {
        let (Ok(key), Ok(sig)) = (
            p384::ecdsa::VerifyingKey::from_sec1_bytes(&point),
            p384::ecdsa::Signature::from_slice(signature),
        ) else {
            return Ok(false);
        };
        key.verify(data, &sig).is_ok()
    };
    Ok(ok)
}

/// An RFC 3110 RSA public key: exponent and modulus, big-endian.
struct RsaKey<'a> {
    exponent: u64,
    modulus: &'a [u8],
}

/// Decodes the RFC 3110 encoding: a one-octet exponent length (or a zero
/// octet and a two-octet length), the exponent, then the modulus.
fn parse_rsa_key(key_data: &[u8]) -> Result<RsaKey<'_>, Error> {
    let invalid = |d: String| Error::InvalidKey(d);
    if key_data.len() < RSA_MIN_KEY_DATA {
        return Err(invalid(format!(
            "RSA key too short ({} bytes)",
            key_data.len()
        )));
    }
    let (exp_len, rest) = match key_data[0] {
        0 => (
            usize::from(u16::from_be_bytes([key_data[1], key_data[2]])),
            &key_data[3..],
        ),
        n => (usize::from(n), &key_data[1..]),
    };
    if exp_len == 0 {
        return Err(invalid("RSA exponent length is zero".into()));
    }
    if exp_len > rest.len() {
        return Err(invalid(format!(
            "RSA key truncated in exponent (need {exp_len}, have {})",
            rest.len()
        )));
    }
    let (exp_bytes, modulus) = rest.split_at(exp_len);
    let exponent = exponent_value(exp_bytes)
        .ok_or_else(|| invalid("RSA exponent does not fit in int64".into()))?;
    if exponent < RSA_MIN_EXPONENT {
        return Err(invalid(format!(
            "RSA exponent {exponent} is implausibly small"
        )));
    }
    Ok(RsaKey { exponent, modulus })
}

/// The big-endian exponent, if it fits in an `i64` (Go `IsInt64`).
fn exponent_value(bytes: &[u8]) -> Option<u64> {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let significant = &bytes[start..];
    if significant.len() > U64_OCTETS {
        return None;
    }
    let value = significant
        .iter()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    i64::try_from(value).is_ok().then_some(value)
}

/// The digest of `data` and the PKCS #1 v1.5 scheme for an RSA
/// algorithm.
fn rsa_digest(algorithm: u8, data: &[u8]) -> (Vec<u8>, Pkcs1v15Sign) {
    let (digest, prefix): (Vec<u8>, &[u8]) = match algorithm {
        ALGO_RSASHA256 => (Sha256::digest(data).to_vec(), DIGEST_INFO_SHA256),
        ALGO_RSASHA512 => (Sha512::digest(data).to_vec(), DIGEST_INFO_SHA512),
        _ => (Sha1::digest(data).to_vec(), DIGEST_INFO_SHA1),
    };
    let scheme = Pkcs1v15Sign {
        hash_len: Some(digest.len()),
        prefix: prefix.into(),
    };
    (digest, scheme)
}

fn verify_rsa(
    algorithm: u8,
    key_data: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Result<bool, Error> {
    let key = parse_rsa_key(key_data)?;
    if key.exponent > RSA_MAX_EXPONENT || key.exponent % 2 == 0 {
        return Ok(false);
    }
    let Ok(public) = RsaPublicKey::new_with_size_limits(
        BoxedUint::from_be_slice_vartime(key.modulus),
        BoxedUint::from(key.exponent),
        RSA_MIN_MODULUS_BITS..=RSA_MAX_MODULUS_BITS,
    ) else {
        return Ok(false);
    };
    let (digest, scheme) = rsa_digest(algorithm, data);
    Ok(public.verify(scheme, &digest, signature).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_err(key_data: &[u8]) -> Error {
        parse_rsa_key(key_data).err().expect("an error")
    }

    #[test]
    fn rsa_key_encodings() {
        assert!(key_err(&[1, 3]).is_invalid_key());
        let k = parse_rsa_key(&[1, 3, 0xab, 0xcd]).ok().unwrap();
        assert_eq!((k.exponent, k.modulus), (3, &[0xab, 0xcd][..]));
        let k = parse_rsa_key(&[0, 0, 3, 1, 0, 1, 0xff]).ok().unwrap();
        assert_eq!((k.exponent, k.modulus), (65537, &[0xff][..]));
        let k = parse_rsa_key(&[9, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0xff])
            .ok()
            .unwrap();
        assert_eq!(k.exponent, 3);
        for bad in [
            &[0, 0, 0, 1][..],                         // zero length
            &[4, 1, 0, 1][..],                         // truncated exponent
            &[1, 2, 0xff][..],                         // exponent 2
            &[9, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0xff][..], // over 8 octets
            &[8, 0x80, 0, 0, 0, 0, 0, 0, 0, 0xff][..], // over i64::MAX
        ] {
            assert!(key_err(bad).is_invalid_key(), "{bad:?}");
        }
    }

    #[test]
    fn unsupported_and_malformed() {
        let err = |r: Result<bool, Error>| r.expect_err("an error");
        assert!(err(verify(16, &[0; 57], b"x", &[0; 114])).is_unsupported_algorithm());
        assert!(err(verify(ALGO_ED25519, &[0; 31], b"x", &[0; 64])).is_invalid_key());
        assert!(err(verify(ALGO_ECDSAP256SHA256, &[0; 63], b"x", &[0; 64])).is_invalid_key());
        assert!(err(verify(ALGO_ECDSAP384SHA384, &[0; 96], b"x", &[0; 95])).is_invalid_signature());
        // A point not on the curve, a short Ed25519 signature: no error.
        assert_eq!(
            verify(ALGO_ECDSAP256SHA256, &[0; 64], b"x", &[1; 64]),
            Ok(false)
        );
        assert_eq!(verify(ALGO_ED25519, &[0; 32], b"x", &[0; 63]), Ok(false));
        // A 16-bit modulus and an even exponent are refused, not errors.
        assert_eq!(
            verify(ALGO_RSASHA256, &[1, 3, 0xab, 0xcd], b"x", &[0; 2]),
            Ok(false)
        );
        assert_eq!(
            verify(ALGO_RSASHA256, &[1, 4, 0xab, 0xcd], b"x", &[0; 2]),
            Ok(false)
        );
    }
}
