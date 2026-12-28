//! Signatures that verified, remembered across validations.

use std::cell::OnceCell;
use std::collections::HashSet;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use sha2::{Digest, Sha256};

use super::{Dnskey, Error};

/// The largest number of signatures a [`VerifiedSignatures`] remembers.
/// Validating some hundred names takes a few hundred. Each chain is walked
/// from the root, so the signatures of the root and the top-level domains,
/// which most names share, are among the first.
const MAX_VERIFIED_SIGNATURES: usize = 4096;

/// The largest RSA modulus in DNSSEC, and the largest exponent (RFC 3110 §2:
/// 4096 bits each).
const MAX_RSA_OCTETS: usize = 4096 / 8;

/// The most octets of a signature that a [`VerifiedSignatures`] is used with:
/// those of an RSA signature, which is as long as the modulus. No DNSSEC
/// algorithm has larger ones. Larger ones are not hashed: a server can put one
/// beside thousands of keys that take no time to reject.
const MAX_REMEMBERED_SIGNATURE_OCTETS: usize = MAX_RSA_OCTETS;

/// The same of a public key: those of an RSA key, the length of the exponent
/// in up to 3 octets, the exponent and the modulus.
const MAX_REMEMBERED_KEY_OCTETS: usize = 3 + 2 * MAX_RSA_OCTETS;

/// A SHA-256 digest.
type Sha256Digest = [u8; 32];

/// Remembers signatures that verified, so that a set of validations that see
/// the same ones, such as those of the root zone, make the public-key
/// computation for each once. Create one for the set, give it to each
/// verifier ([`VerifierBuilder::verified_signatures`]), and drop it with the
/// set.
///
/// What it holds is that a signature is one over some data by a key: the
/// algorithm, the whole public key, all of the signed data (RFC 4034
/// §3.1.8.1) and the whole signature, as [`Dnskey::verify`] gets them. That
/// does not depend on the time, the zone or the trust anchors. Everything
/// else that decides whether an RRSIG verifies is checked each time: its
/// validity window, its signer, and the flags, the key tag and the
/// authentication of the key. Verifiers of any kind can therefore share one,
/// and no outcome differs from that without it.
///
/// A signature that did not verify, or could not be checked, is not
/// remembered. Nor is one beyond the first 4,096, which a single zone with
/// many signatures can fill, or one of more than 512 octets or by a key of
/// more than 1,027, the most that DNSSEC allows. Each of these is checked
/// again each time, with the same outcome. Safe to share between threads.
///
/// [`VerifierBuilder::verified_signatures`]: crate::verifier::VerifierBuilder::verified_signatures
#[derive(Default)]
pub struct VerifiedSignatures {
    /// Of each signature, [`name_of_signature`].
    names: Mutex<HashSet<Sha256Digest>>,
}

impl fmt::Debug for VerifiedSignatures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedSignatures")
            .field("len", &self.len())
            .finish()
    }
}

impl VerifiedSignatures {
    /// One that holds nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of signatures remembered.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether no signature is remembered.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    fn holds(&self, name: &Sha256Digest) -> bool {
        self.lock().contains(name)
    }

    fn add(&self, name: Sha256Digest) {
        let mut names = self.lock();
        if names.len() < MAX_VERIFIED_SIGNATURES {
            names.insert(name);
        }
    }

    /// The set, also after a panic in another thread poisoned the lock (each
    /// operation leaves the set consistent).
    fn lock(&self) -> MutexGuard<'_, HashSet<Sha256Digest>> {
        self.names.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// What gives the outcome of [`Dnskey::verify`] for `signature` over `data`
/// under a key, without computing it when `verified` holds that it verifies.
pub(super) fn verify_with<'a>(
    verified: Option<&'a VerifiedSignatures>,
    data: &'a [u8],
    signature: &'a [u8],
) -> impl Fn(&Dnskey) -> Result<bool, Error> + 'a {
    let verified = verified.filter(|_| signature.len() <= MAX_REMEMBERED_SIGNATURE_OCTETS);
    // Once, as any number of keys can have one tag, and only for a key that
    // needs it.
    let digest = OnceCell::new();
    move |key| {
        let usable = verified.filter(|_| key.key_data.len() <= MAX_REMEMBERED_KEY_OCTETS);
        let Some(verified) = usable else {
            return key.verify(data, signature);
        };
        let digest = digest.get_or_init(|| Sha256Digest::from(Sha256::digest(data)));
        let name = name_of_signature(key, digest, signature);
        if verified.holds(&name) {
            return Ok(true);
        }
        let is_verified = key.verify(data, signature)?;
        if is_verified {
            verified.add(name);
        }
        Ok(is_verified)
    }
}

/// Names `signature` under `key` over the data with the SHA-256 digest
/// `digest`. Each part has a fixed size or its length before it, so that no
/// other parts give the same octets.
fn name_of_signature(key: &Dnskey, digest: &Sha256Digest, signature: &[u8]) -> Sha256Digest {
    let length = |octets: &[u8]| (octets.len() as u64).to_be_bytes();
    let mut h = Sha256::new();
    h.update([key.algorithm]);
    h.update(length(&key.key_data));
    h.update(&key.key_data);
    h.update(digest);
    h.update(length(signature));
    h.update(signature);
    h.finalize().into()
}

/// dnsdata-go `dnssec/verified_signatures_test.go`.
#[cfg(all(test, feature = "signer"))]
mod tests {
    use std::sync::Arc;

    use super::super::signer::{Key, parse_bind_private};
    use super::super::{KeyVerifyMode, Rrsig, SigStatus, Zone};
    use super::*;
    use crate::codec::base64_std;
    use crate::types::{
        ALGO_ECDSAP256SHA256, ALGO_ECDSAP384SHA384, ALGO_ED25519, ALGO_RSASHA256, CLASS_IN, TYPE_A,
        TYPE_DNSKEY,
    };
    use crate::zone::ResourceRecord;

    const OWNER: &str = "www.example.";
    const APEX: &str = "example.";
    const FLAGS_ZSK: u16 = 256;

    /// Data with a signature over it under `key`.
    #[derive(Clone)]
    struct Signed {
        key: Dnskey,
        data: Vec<u8>,
        signature: Vec<u8>,
    }

    fn signing_key(algorithm: u8, seed: u8) -> Key {
        let octets = if algorithm == ALGO_ECDSAP384SHA384 {
            48
        } else {
            32
        };
        let text = format!(
            "Private-key-format: v1.3\nAlgorithm: {algorithm} (TEST)\nPrivateKey: {}\n",
            base64_std(&vec![seed; octets])
        );
        parse_bind_private(APEX, FLAGS_ZSK, text.as_bytes()).expect("key")
    }

    fn sign(key: &Key, data: &[u8]) -> Signed {
        Signed {
            key: key.dnskey(),
            data: data.to_vec(),
            signature: key.sign(data).expect("signature"),
        }
    }

    impl Signed {
        fn name(&self) -> Sha256Digest {
            let digest = Sha256::digest(&self.data).into();
            name_of_signature(&self.key, &digest, &self.signature)
        }

        fn verify(&self, v: &VerifiedSignatures) -> Result<bool, Error> {
            verify_with(Some(v), &self.data, &self.signature)(&self.key)
        }

        fn with_key(&self, algorithm: u8, key_data: Vec<u8>) -> Self {
            let key = Dnskey::new(APEX, FLAGS_ZSK, 3, algorithm, key_data);
            Self {
                key,
                ..self.clone()
            }
        }
    }

    fn flipped(octets: &[u8], bit: usize) -> Vec<u8> {
        let mut out = octets.to_vec();
        out[bit / 8] ^= 1 << (bit % 8);
        out
    }

    #[test]
    fn remembers_what_verifies() {
        for algorithm in [ALGO_ECDSAP256SHA256, ALGO_ECDSAP384SHA384, ALGO_ED25519] {
            let d = sign(&signing_key(algorithm, 1), b"data");
            let v = VerifiedSignatures::new();
            assert!(v.is_empty());
            for _ in 0..2 {
                assert_eq!(d.verify(&v), Ok(true), "algorithm {algorithm}");
                assert!(v.holds(&d.name()), "algorithm {algorithm}");
                assert_eq!(v.len(), 1, "algorithm {algorithm}");
            }
        }
    }

    /// A signature held is not computed: one that does not verify does once
    /// its name is put there, which no public function can do.
    #[test]
    fn does_not_compute_again() {
        let mut d = sign(&signing_key(ALGO_ED25519, 1), b"data");
        d.signature = flipped(&d.signature, 0);
        let v = VerifiedSignatures::new();
        assert_eq!(d.verify(&v), Ok(false));
        v.add(d.name());
        assert_eq!(d.verify(&v), Ok(true));
    }

    /// Every bit of the key, the data and the signature, and every
    /// algorithm, counts: what differs in one is not the signature held.
    #[test]
    fn other_content_is_not_held() {
        for algorithm in [ALGO_ECDSAP256SHA256, ALGO_ED25519] {
            let d = sign(&signing_key(algorithm, 1), b"some data");
            let v = VerifiedSignatures::new();
            assert_eq!(d.verify(&v), Ok(true));
            let keys = (0..d.key.key_data.len() * 8)
                .map(|bit| d.with_key(algorithm, flipped(&d.key.key_data, bit)));
            let data = (0..d.data.len() * 8).map(|bit| Signed {
                data: flipped(&d.data, bit),
                ..d.clone()
            });
            let signatures = (0..d.signature.len() * 8).map(|bit| Signed {
                signature: flipped(&d.signature, bit),
                ..d.clone()
            });
            let algorithms = (0..=u8::MAX)
                .filter(|other| *other != algorithm)
                .map(|other| d.with_key(other, d.key.key_data.clone()));
            for (i, other) in keys
                .chain(data)
                .chain(signatures)
                .chain(algorithms)
                .enumerate()
            {
                assert!(!v.holds(&other.name()), "algorithm {algorithm}, change {i}");
                // The computation is slow without optimisation.
                if i % 16 == 0 {
                    let want = other.key.verify(&other.data, &other.signature);
                    assert_eq!(other.verify(&v), want, "algorithm {algorithm}, change {i}");
                }
            }
            assert_eq!(v.len(), 1);
        }
    }

    /// The same octets split otherwise between the key, the data and the
    /// signature are another name.
    #[test]
    fn a_name_says_where_the_parts_end() {
        const SIZE: usize = 6;
        let octets = [0u8; SIZE];
        let mut names = HashSet::new();
        for i in 0..=SIZE {
            for j in i..=SIZE {
                let split = Signed {
                    key: Dnskey::new(APEX, FLAGS_ZSK, 3, 0, octets[..i].to_vec()),
                    data: octets[i..j].to_vec(),
                    signature: octets[j..].to_vec(),
                };
                assert!(names.insert(split.name()), "{i} and {j}");
            }
        }
        // A key that ends like a digest, with the signature that begins with
        // one.
        let digest: Sha256Digest = Sha256::digest(octets).into();
        let key = |data: Vec<u8>| Dnskey::new(APEX, FLAGS_ZSK, 3, 0, data);
        let long = key([&[1][..], &digest].concat());
        assert_ne!(
            name_of_signature(&long, &digest, &[]),
            name_of_signature(&key(vec![1]), &digest, &digest)
        );
        // The octets of the two are the same but for the length of the key.
        let other: Sha256Digest = Sha256::digest(b"other data").into();
        let length = |n: usize| (n as u64).to_be_bytes();
        let signature = [&other[..], &length(1), &[9]].concat();
        let longer = key([&[1][..], &digest, &length(signature.len())].concat());
        assert_ne!(
            name_of_signature(&key(vec![1]), &digest, &signature),
            name_of_signature(&longer, &other, &[9])
        );
    }

    /// The largest signature is that of an RSA key of 4096 bits, and the
    /// largest key one whose exponent has 4096 bits too. For larger ones
    /// nothing is looked up or remembered.
    #[test]
    fn is_not_used_for_larger_parts_than_dnssec_has() {
        for (key_octets, signature_octets, is_used) in
            [(1027, 512, true), (1028, 512, false), (1027, 513, false)]
        {
            let d = Signed {
                key: Dnskey::new(APEX, FLAGS_ZSK, 3, ALGO_ED25519, vec![0; key_octets]),
                data: b"data".to_vec(),
                signature: vec![0; signature_octets],
            };
            let v = VerifiedSignatures::new();
            assert!(d.verify(&v).is_err_and(|e| e.is_invalid_key()));
            v.add(d.name());
            assert_eq!(
                d.verify(&v) == Ok(true),
                is_used,
                "a key of {key_octets} octets, a signature of {signature_octets}"
            );
        }
    }

    /// The RSA key and signature of `tests/dnssec_crypto.rs`. Zeros before
    /// the exponent give another form of the same key.
    #[test]
    fn remembers_an_rsa_key_of_the_largest_size() {
        const MESSAGE: &[u8] = b"dnsdata-rs known answer";
        const KEY: &str = "AwEAAdDDNV9QtqoYJmTFH2UwpyAHdRrlD3qOCFfgNiC1B9EyKSPm+Wf34PfSefz/muvVDXDktf85cU7rFC2cdT+lgqy8zdlDad1qKuwZaDzUVxt8tncUvpjrcwHk2Fnk5pr87K/ynkk9RIfem9+fyIKCUelzqi+my53aeyHs2L0CHWQh";
        const SIGNATURE: &str = "PLYELWnZUZAJbU76quMACJeZtclL4dlEf0EUpILiUdL1y271cSrlGf+j4PEUbU0P+Z3HbaxXGK1vvJ1qBwzRHOAwSN5goDuIuBVrjaebK5+7kVU1beKLfzB8UR7SfZ9PjCeGV5mZt8h0IOCV7SmfvqD9XTuChoh0F7lcC5d1M30=";
        const EXPONENT: &[u8] = &[1, 0, 1];
        const MODULUS_OCTETS: usize = 128;
        let parsed = Dnskey::parse(APEX, &format!("256 3 {ALGO_RSASHA256} {KEY}")).expect("key");
        let modulus = &parsed.key_data[parsed.key_data.len() - MODULUS_OCTETS..];
        let rrsig = format!("A {ALGO_RSASHA256} 1 60 0 0 1 {APEX} {SIGNATURE}");
        let signature = Rrsig::parse(&rrsig).expect("RRSIG").signature;
        for (octets, len) in [(1027, 1), (1028, 0)] {
            let exponent_octets = octets - 3 - MODULUS_OCTETS;
            let [_, _, .., high, low] = exponent_octets.to_be_bytes();
            let zeros = vec![0; exponent_octets - EXPONENT.len()];
            let key_data = [&[0, high, low][..], &zeros, EXPONENT, modulus].concat();
            assert_eq!(key_data.len(), octets);
            let d = Signed {
                key: Dnskey::new(APEX, FLAGS_ZSK, 3, ALGO_RSASHA256, key_data),
                data: MESSAGE.to_vec(),
                signature: signature.clone(),
            };
            let v = VerifiedSignatures::new();
            for _ in 0..2 {
                assert_eq!(d.verify(&v), Ok(true), "{octets} octets");
                assert_eq!(v.len(), len, "{octets} octets");
            }
        }
    }

    /// What does not verify, and what cannot be checked, is not remembered,
    /// and has the same outcome the second time.
    #[test]
    fn failures_are_not_remembered() {
        let good = sign(&signing_key(ALGO_ECDSAP256SHA256, 1), b"data");
        let broken = Signed {
            signature: flipped(&good.signature, 9),
            ..good.clone()
        };
        let short = Signed {
            signature: good.signature[1..].to_vec(),
            ..good.clone()
        };
        let malformed = good.with_key(ALGO_ECDSAP256SHA256, good.key.key_data[1..].to_vec());
        let unknown = good.with_key(16, good.key.key_data.clone());
        for _ in 0..2 {
            let v = VerifiedSignatures::new();
            for _ in 0..2 {
                assert_eq!(broken.verify(&v), Ok(false));
                assert!(short.verify(&v).is_err_and(|e| e.is_invalid_signature()));
                assert!(malformed.verify(&v).is_err_and(|e| e.is_invalid_key()));
                assert!(
                    unknown
                        .verify(&v)
                        .is_err_and(|e| e.is_unsupported_algorithm())
                );
                assert!(v.is_empty());
            }
        }
    }

    /// Beyond the largest number a signature is computed each time, and those
    /// remembered before stay.
    #[test]
    fn remembers_no_more_than_the_largest_number() {
        let key = signing_key(ALGO_ED25519, 1);
        let first = sign(&key, b"first");
        let v = VerifiedSignatures::new();
        assert_eq!(first.verify(&v), Ok(true));
        for i in 0..MAX_VERIFIED_SIGNATURES - 2 {
            v.add(Sha256::digest(i.to_be_bytes()).into());
        }
        for (i, is_held) in [(0u8, true), (1, false), (2, false)] {
            let d = sign(&key, &[i]);
            for _ in 0..2 {
                assert_eq!(d.verify(&v), Ok(true), "signature {i}");
            }
            assert_eq!(v.holds(&d.name()), is_held, "signature {i}");
            assert_eq!(v.len(), MAX_VERIFIED_SIGNATURES);
            let broken = Signed {
                signature: flipped(&d.signature, 0),
                ..d
            };
            assert_eq!(broken.verify(&v), Ok(false), "signature {i}, broken");
        }
        assert!(v.holds(&first.name()));
    }

    #[test]
    fn is_shared_between_threads() {
        const SIGNATURES: usize = 8;
        let key = signing_key(ALGO_ED25519, 1);
        let all: Vec<Signed> = (0..SIGNATURES).map(|i| sign(&key, &[i as u8])).collect();
        let v = VerifiedSignatures::new();
        std::thread::scope(|scope| {
            for t in 0..4 {
                let (all, v) = (&all, &v);
                scope.spawn(move || {
                    for i in 0..SIGNATURES {
                        let d = &all[(i + t) % SIGNATURES];
                        assert_eq!(d.verify(v), Ok(true));
                        let broken = Signed {
                            signature: flipped(&d.signature, t),
                            ..d.clone()
                        };
                        assert_eq!(broken.verify(v), Ok(false));
                    }
                });
            }
        });
        assert_eq!(v.len(), SIGNATURES);
    }

    fn signed_a(key: &Key, flags: u16, protocol: u8) -> (Zone, Rrsig) {
        signed_a_at(OWNER, key, flags, protocol)
    }

    /// A zone of an A record at `at`, its RRSIG by `key`, valid from 1000 to
    /// 2000, and the DNSKEY of `key` with the given flags and protocol; and
    /// the RRSIG.
    fn signed_a_at(at: &str, key: &Key, flags: u16, protocol: u8) -> (Zone, Rrsig) {
        let add = |z: &mut Zone, owner: &str, rr_type: u16, value: &str| {
            z.add_rr(ResourceRecord::new(owner, 300, CLASS_IN, rr_type, value));
        };
        let mut z = Zone::new();
        add(&mut z, at, TYPE_A, "192.0.2.1");
        let unsigned = Rrsig {
            signer: APEX.to_string(),
            ..Rrsig::new(at, 300, TYPE_A, 1000, 2000, &key.dnskey())
        };
        let target = z.create_digest_target(&unsigned, at, TYPE_A);
        let sig = Rrsig {
            signature: key
                .sign(&target.expect("digest").expect("RRset"))
                .expect("signature"),
            ..unsigned
        };
        let published = format!(
            "{flags} {protocol} {} {}",
            key.algorithm(),
            base64_std(key.public_key())
        );
        add(&mut z, APEX, TYPE_DNSKEY, &published);
        (z, sig)
    }

    /// A key without the Zone Key flag and with protocol 4 has the key tag of
    /// the zone key with the same public key, so all that names a signature
    /// is the same. Only the check of the flags tells them apart.
    #[test]
    fn the_flags_of_the_key_are_checked_each_time() {
        let key = signing_key(ALGO_ECDSAP256SHA256, 1);
        let v = Arc::new(VerifiedSignatures::new());
        let (mut z, sig) = signed_a(&key, FLAGS_ZSK, 3);
        z.set_verified_signatures(Some(Arc::clone(&v)));
        let checked = z.check_rrsig(OWNER, TYPE_A, &sig, KeyVerifyMode::None);
        assert_eq!((checked, v.len()), ((SigStatus::Verified, None), 1));

        let (mut other, _) = signed_a(&key, 0, 4);
        other.set_verified_signatures(Some(Arc::clone(&v)));
        let keys = other.find_dnskeys(APEX, sig.key_tag, sig.algorithm);
        assert_eq!(keys.len(), 1, "the key tag of the zone key");
        let target = other.create_digest_target(&sig, OWNER, TYPE_A);
        let same = Signed {
            key: keys[0].clone(),
            data: target.expect("digest").expect("RRset"),
            signature: sig.signature.clone(),
        };
        assert!(v.holds(&same.name()), "it is the signature remembered");
        let checked = other.check_rrsig(OWNER, TYPE_A, &sig, KeyVerifyMode::None);
        assert_eq!(checked, (SigStatus::NoMatchingKey, None));
    }

    /// A signature that verifies, by the key of a zone that does not have the
    /// name, is rejected with the signature remembered too.
    #[test]
    fn the_signer_is_checked_each_time() {
        const OUTSIDE: &str = "www.other.";
        let key = signing_key(ALGO_ECDSAP256SHA256, 1);
        let (mut z, sig) = signed_a_at(OUTSIDE, &key, FLAGS_ZSK, 3);
        let target = z.create_digest_target(&sig, OUTSIDE, TYPE_A);
        let same = Signed {
            key: key.dnskey(),
            data: target.expect("digest").expect("RRset"),
            signature: sig.signature.clone(),
        };
        let v = Arc::new(VerifiedSignatures::new());
        assert_eq!((same.verify(&v), v.len()), (Ok(true), 1));
        z.set_verified_signatures(Some(Arc::clone(&v)));
        let checked = z.check_rrsig(OUTSIDE, TYPE_A, &sig, KeyVerifyMode::None);
        assert_eq!(checked, (SigStatus::Invalid, None));
    }

    /// The checks before the signature are made each time.
    #[test]
    fn the_other_checks_are_made_each_time() {
        let key = signing_key(ALGO_ED25519, 1);
        let v = Arc::new(VerifiedSignatures::new());
        let (mut z, sig) = signed_a(&key, FLAGS_ZSK, 3);
        z.set_verified_signatures(Some(Arc::clone(&v)));
        let status = |z: &Zone, mode| z.check_rrsig(OWNER, TYPE_A, &sig, mode).0;
        for (now, want) in [
            (1500, SigStatus::Verified),
            (2001, SigStatus::Expired),
            (999, SigStatus::NotYetValid),
            (2000, SigStatus::Verified),
        ] {
            z.set_clock(Some(Arc::new(move || now)));
            assert_eq!(status(&z, KeyVerifyMode::None), want, "at {now}");
        }
        assert_eq!(status(&z, KeyVerifyMode::Ksk), SigStatus::NoMatchingKey);
        z.add_trusted_key(&key.dnskey());
        assert_eq!(status(&z, KeyVerifyMode::Ksk), SigStatus::Verified);
        assert_eq!(v.len(), 1);
        // Another record joins the RRset: other data.
        z.add_rr(ResourceRecord::new(
            OWNER,
            300,
            CLASS_IN,
            TYPE_A,
            "192.0.2.2",
        ));
        assert_eq!(status(&z, KeyVerifyMode::None), SigStatus::Invalid);
    }

    /// The zone that a check is made in is one like the zone checked.
    #[test]
    fn a_zone_like_another_has_what_it_remembers() {
        let v = Arc::new(VerifiedSignatures::new());
        let (mut z, _) = signed_a(&signing_key(ALGO_ED25519, 1), FLAGS_ZSK, 3);
        z.set_verified_signatures(Some(Arc::clone(&v)));
        assert_eq!(Arc::strong_count(&v), 2);
        let _like = z.empty_like();
        assert_eq!(Arc::strong_count(&v), 3);
    }
}
