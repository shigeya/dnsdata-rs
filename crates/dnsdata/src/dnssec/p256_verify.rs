//! P-256 signatures over SHA-256 (RFC 6605, algorithm 13), checked by one
//! of two implementations: the `p256` crate, or `ring` with the `p256-ring`
//! feature (native targets only). They give the same results; the tests of
//! this module compare them when both are built.
//!
//! Each takes `point`, an uncompressed SEC1 point, and `signature`, r and s
//! of 32 octets each. A point that is not on the curve, or an r or s out of
//! range, verifies nothing.

#[cfg(not(all(feature = "p256-ring", not(target_arch = "wasm32"))))]
pub(super) use with_p256 as verify_p256;
#[cfg(all(feature = "p256-ring", not(target_arch = "wasm32")))]
pub(super) use with_ring as verify_p256;

#[cfg(any(test, not(all(feature = "p256-ring", not(target_arch = "wasm32")))))]
pub(super) fn with_p256(point: &[u8], data: &[u8], signature: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier as _;
    use p256::ecdsa::{Signature, VerifyingKey};

    let (Ok(key), Ok(sig)) = (
        VerifyingKey::from_sec1_bytes(point),
        Signature::from_slice(signature),
    ) else {
        return false;
    };
    key.verify(data, &sig).is_ok()
}

#[cfg(all(feature = "p256-ring", not(target_arch = "wasm32")))]
pub(super) fn with_ring(point: &[u8], data: &[u8], signature: &[u8]) -> bool {
    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(data, signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};

    use super::*;

    const COORD_LEN: usize = 32;
    const DATA: &[u8] = b"the data that an RRSIG covers";
    /// The order of the group, which r and s are less than.
    const ORDER: [u8; COORD_LEN] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    /// The prime of the field, which the coordinates are less than.
    const PRIME: [u8; COORD_LEN] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ];

    struct Case {
        what: String,
        point: Vec<u8>,
        data: Vec<u8>,
        signature: Vec<u8>,
        verifies: bool,
    }

    fn key_and_signature(seed: u8) -> (Vec<u8>, Vec<u8>) {
        let key = SigningKey::from_slice(&[seed; COORD_LEN]).expect("scalar");
        let point = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        let signature: Signature = key.sign(DATA);
        (point, signature.to_bytes().to_vec())
    }

    /// `ORDER - s`: the other s that makes a valid signature with the same r.
    fn negated(s: &[u8]) -> Vec<u8> {
        let mut out = vec![0; COORD_LEN];
        let mut borrow = 0;
        for i in (0..COORD_LEN).rev() {
            let d = i32::from(ORDER[i]) - i32::from(s[i]) - borrow;
            borrow = i32::from(d < 0);
            out[i] = d.rem_euclid(256) as u8;
        }
        out
    }

    fn with_bit_changed(octets: &[u8], i: usize) -> Vec<u8> {
        let mut out = octets.to_vec();
        out[i] ^= 1 << (i % 8);
        out
    }

    fn cases(seed: u8) -> Vec<Case> {
        let (point, signature) = key_and_signature(seed);
        let (r, s) = signature.split_at(COORD_LEN);
        let (x, y) = point[1..].split_at(COORD_LEN);
        let case = |what: String, point: &[u8], signature: &[u8], verifies: bool| Case {
            what: format!("key {seed}: {what}"),
            point: point.to_vec(),
            data: DATA.to_vec(),
            signature: signature.to_vec(),
            verifies,
        };
        let sig_case = |what, r: &[u8], s: &[u8]| case(what, &point, &[r, s].concat(), false);
        let key_case =
            |what, x: &[u8], y: &[u8]| case(what, &[&[4], x, y].concat(), &signature, false);
        let mut out = vec![
            case("as signed".into(), &point, &signature, true),
            // Neither implementation asks for the lower of the two s.
            case("n - s".into(), &point, &[r, &negated(s)].concat(), true),
            Case {
                data: b"other data".to_vec(),
                ..case("other data".into(), &point, &signature, false)
            },
            Case {
                data: Vec::new(),
                ..case("no data".into(), &point, &signature, false)
            },
            sig_case("s before r".into(), s, r),
            key_case("y before x".into(), y, x),
        ];
        // Values that r, s and the coordinates cannot have, or not here.
        let mut one = [0; COORD_LEN];
        one[COORD_LEN - 1] = 1;
        for (name, v) in [
            ("0", [0; COORD_LEN]),
            ("1", one),
            ("the order", ORDER),
            ("the prime", PRIME),
            ("all ones", [0xff; COORD_LEN]),
        ] {
            out.extend([
                sig_case(format!("r is {name}"), &v, s),
                sig_case(format!("s is {name}"), r, &v),
                sig_case(format!("r and s are {name}"), &v, &v),
                key_case(format!("x is {name}"), &v, y),
                key_case(format!("y is {name}"), x, &v),
                key_case(format!("x and y are {name}"), &v, &v),
            ]);
        }
        for i in 0..signature.len() {
            let changed = with_bit_changed(&signature, i);
            out.push(case(
                format!("signature octet {i}"),
                &point,
                &changed,
                false,
            ));
            let changed = with_bit_changed(&point, i + 1);
            out.push(case(format!("key octet {i}"), &changed, &signature, false));
        }
        out
    }

    /// With the `p256-ring` feature, `verify_p256` is ring; without it, the
    /// two are one, and the cases still have to hold.
    #[test]
    fn both_implementations_give_the_same_result() {
        for c in (1..=4).flat_map(cases) {
            let got = [
                with_p256(&c.point, &c.data, &c.signature),
                verify_p256(&c.point, &c.data, &c.signature),
            ];
            assert_eq!(got, [c.verifies; 2], "{}", c.what);
        }
    }
}
