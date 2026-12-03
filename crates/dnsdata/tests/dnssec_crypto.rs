//! Known answers from dnsdata-go's crypto: a fixed message signed by Go
//! (`crypto/rsa` PKCS #1 v1.5 with SHA-1 / SHA-256 / SHA-512,
//! `crypto/ecdsa` P-256 / P-384) verifies here under the DNSKEY key
//! field Go wrote, and a changed message or signature does not.

use dnsdata::dnssec::{Dnskey, Rrsig};
use dnsdata::types::{
    ALGO_ECDSAP256SHA256, ALGO_ECDSAP384SHA384, ALGO_RSASHA1, ALGO_RSASHA1NSEC3SHA1,
    ALGO_RSASHA256, ALGO_RSASHA512,
};

const MESSAGE: &[u8] = b"dnsdata-rs known answer";

/// RFC 3110 key field of a 1024-bit RSA key, exponent 65537.
const RSA_KEY: &str = "AwEAAdDDNV9QtqoYJmTFH2UwpyAHdRrlD3qOCFfgNiC1B9EyKSPm+Wf34PfSefz/muvVDXDktf85cU7rFC2cdT+lgqy8zdlDad1qKuwZaDzUVxt8tncUvpjrcwHk2Fnk5pr87K/ynkk9RIfem9+fyIKCUelzqi+my53aeyHs2L0CHWQh";
const RSA_SIG_SHA1: &str = "YPbQO/EHnncicIBMOCiKq8TbTOTil8O4qG8NdBGJi9rJcN66ZL8ELtie7S9biqK9sbESdFJJLHmc4FSsicZFwSRiwXWghf5zZ91ir0aEddjCyOgz6U94lySSolMCWaVeOu1TVxRuHmO/vq3GK8xiW/V5DH0EVrB/K7+CyGrFGxs=";
const RSA_SIG_SHA256: &str = "PLYELWnZUZAJbU76quMACJeZtclL4dlEf0EUpILiUdL1y271cSrlGf+j4PEUbU0P+Z3HbaxXGK1vvJ1qBwzRHOAwSN5goDuIuBVrjaebK5+7kVU1beKLfzB8UR7SfZ9PjCeGV5mZt8h0IOCV7SmfvqD9XTuChoh0F7lcC5d1M30=";
const RSA_SIG_SHA512: &str = "j5jdE13H1mtJ/ZHX8DvaZJxH+Rn0VBn57lJ/9H9sRF0jLOT53xfc0xQE/wxEVlFy5vUrPzcM0fbjlP6G5TP9APKECpd/rOuPttKKfoM8hOEg+b0S3q9bBsnqggzpKjD8me39Og10KOmMzM965HOqvGyNjsz4pTF4lH/SZ15nzEU=";
const P256_KEY: &str =
    "TtsYjkg25LxRGSrnctVHvvCuhKV/dEObgnzfmFFeCLoi1sMYDuoYB/6cnVcA/y+D+FAkuCLZk/yKWDVGR6BowQ==";
const P256_SIG: &str =
    "5KoM04KjSDIkgcpNYzyZhAPHqiDXRGLizgNT5SnzkTH8cQ+HL4sFnkpFxS7vaUrSJv5Sek3i4zcpRbISx3DtJQ==";
const P384_KEY: &str = "Ix7qfUOIZSvcM5wl/0lu6HC3xLIWZLT0vgwAl1DwdWLhZswtB1RJfJoi84EzJ46nT3m86dh7ej/SBg2+Zs1AMUlBLx50+bERVr9kQ/orr4pGh6bda+L9F3zTjG9rthlx";
const P384_SIG: &str = "h6Ef1RxslN7WLPhEayoXUW5BXntZ7K08P2KvdTYtg0Kmrkve5RtMDnghAksnWrrDy5YdcuQFR7IK9IkxvDgA94LXo8XXQC0OurJBItpr6YgCOxZoX2CQOJXSQB4PTxT/";

fn key(algorithm: u8, b64: &str) -> Dnskey {
    Dnskey::parse("example.", &format!("256 3 {algorithm} {b64}")).unwrap()
}

/// The signature octets, decoded through the RRSIG parser.
fn signature(b64: &str) -> Vec<u8> {
    Rrsig::parse(&format!("A 8 1 60 0 0 1 example. {b64}"))
        .unwrap()
        .signature
}

fn assert_known_answer(algorithm: u8, key_b64: &str, sig_b64: &str) {
    let k = key(algorithm, key_b64);
    let sig = signature(sig_b64);
    assert_eq!(k.verify(MESSAGE, &sig), Ok(true), "algorithm {algorithm}");
    let other = k.verify(b"another message", &sig);
    assert_eq!(other, Ok(false), "algorithm {algorithm}");
    let mut spoiled = sig.clone();
    spoiled[sig.len() / 2] ^= 0x01;
    let got = k.verify(MESSAGE, &spoiled);
    assert_eq!(got, Ok(false), "algorithm {algorithm}");
}

#[test]
fn rsa_signatures_from_go_verify() {
    assert_known_answer(ALGO_RSASHA1, RSA_KEY, RSA_SIG_SHA1);
    assert_known_answer(ALGO_RSASHA1NSEC3SHA1, RSA_KEY, RSA_SIG_SHA1);
    assert_known_answer(ALGO_RSASHA256, RSA_KEY, RSA_SIG_SHA256);
    assert_known_answer(ALGO_RSASHA512, RSA_KEY, RSA_SIG_SHA512);
}

#[test]
fn rsa_hash_must_match_the_algorithm() {
    let sig = signature(RSA_SIG_SHA256);
    let other_hash = key(ALGO_RSASHA512, RSA_KEY).verify(MESSAGE, &sig);
    assert_eq!(other_hash, Ok(false));
    // A signature of the wrong length does not verify, without an error.
    let short = key(ALGO_RSASHA256, RSA_KEY).verify(MESSAGE, &sig[1..]);
    assert_eq!(short, Ok(false));
}

#[test]
fn out_of_range_values_are_refused_without_errors() {
    // ECDSA r = 0 or s = 0: Go's ecdsa.Verify returns false.
    for (alg, key_b64, sig_b64, n) in [
        (ALGO_ECDSAP256SHA256, P256_KEY, P256_SIG, 32),
        (ALGO_ECDSAP384SHA384, P384_KEY, P384_SIG, 48),
    ] {
        let k = key(alg, key_b64);
        let mut zero_r = signature(sig_b64);
        zero_r[..n].fill(0);
        assert_eq!(k.verify(MESSAGE, &zero_r), Ok(false), "algorithm {alg}");
        let mut zero_s = signature(sig_b64);
        zero_s[n..].fill(0);
        assert_eq!(k.verify(MESSAGE, &zero_s), Ok(false), "algorithm {alg}");
        let short = k.verify(MESSAGE, &zero_s[1..]).unwrap_err();
        assert!(short.is_invalid_signature(), "algorithm {alg}");
    }
    // Ed25519 with S >= L (top bits set): refused, as Go refuses it.
    let ed = Dnskey::new("example.", 256, 3, 15, vec![0x5a; 32]);
    let mut sig = vec![0u8; 64];
    sig[63] = 0xff;
    assert_eq!(ed.verify(MESSAGE, &sig), Ok(false));
    // RSA with an empty or a zero modulus: refused, no panic.
    for key_data in [vec![2, 1, 3], vec![1, 3, 0], vec![1, 3, 0, 0, 0]] {
        let k = Dnskey::new("example.", 256, 3, ALGO_RSASHA256, key_data.clone());
        assert_eq!(k.verify(MESSAGE, &[0; 8]), Ok(false), "{key_data:?}");
    }
}

#[test]
fn ecdsa_signatures_from_go_verify() {
    assert_known_answer(ALGO_ECDSAP256SHA256, P256_KEY, P256_SIG);
    assert_known_answer(ALGO_ECDSAP384SHA384, P384_KEY, P384_SIG);
}
