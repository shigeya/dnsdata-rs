//! Private keys in the ISC / BIND `K*.private` format.

use std::collections::HashMap;

use rsa::{BoxedUint, PrivateKey as RsaPrivateKey};

use super::key::{Key, PrivateKey};
use super::{Error, key_format};
use crate::codec::base64_std_decode;
use crate::types::{
    ALGO_ECDSAP256SHA256, ALGO_ECDSAP384SHA384, ALGO_ED25519, ALGO_RSASHA256, ALGO_RSASHA512,
};
use crate::zone::text::parse_decimal;

/// The length of an Ed25519 seed.
const ED25519_SEED_LEN: usize = 32;
/// The RSA fields, in the order the key is built from them.
const RSA_FIELDS: [&str; 5] = [
    "Modulus",
    "PublicExponent",
    "PrivateExponent",
    "Prime1",
    "Prime2",
];
/// The most octets of a public exponent that fit in an `i64` (Go
/// `IsInt64`).
const I64_OCTETS: usize = 8;

/// Loads a private key in the ISC / BIND `K*.private` format
/// (`Private-key-format: v1.x`, `Algorithm: 13 (ECDSAP256SHA256)`,
/// `PrivateKey: <base64>`, …). The file carries no flags, so the caller
/// supplies them. Supported algorithms: 13 and 14 (`PrivateKey` is the
/// scalar), 15 (`PrivateKey` is the seed), 8 and 10 (`Modulus`,
/// `PublicExponent`, `PrivateExponent`, `Prime1`, `Prime2`).
pub fn parse_bind_private(owner: &str, flags: u16, text: &[u8]) -> Result<Key, Error> {
    let text = String::from_utf8_lossy(text);
    let fields = parse_bind_fields(&text);
    let algorithm = bind_algorithm(fields.get("Algorithm").copied().unwrap_or_default())?;
    let private = match algorithm {
        ALGO_ECDSAP256SHA256 => PrivateKey::P256(
            p256::ecdsa::SigningKey::from_slice(&bind_field(&fields, "PrivateKey")?)
                .map_err(|e| key_format(format!("ECDSA PrivateKey: {e}")))?,
        ),
        ALGO_ECDSAP384SHA384 => PrivateKey::P384(
            p384::ecdsa::SigningKey::from_slice(&bind_field(&fields, "PrivateKey")?)
                .map_err(|e| key_format(format!("ECDSA PrivateKey: {e}")))?,
        ),
        ALGO_ED25519 => bind_ed25519(&fields)?,
        ALGO_RSASHA256 | ALGO_RSASHA512 => bind_rsa(&fields)?,
        _ => {
            return Err(Error::UnsupportedAlgorithm(format!(
                "BIND key algorithm {algorithm}"
            )));
        }
    };
    Key::new(owner, flags, algorithm, private)
}

/// The `Name: value` lines; a name holding a blank is not a field. A
/// later line replaces an earlier one of the same name.
fn parse_bind_fields(text: &str) -> HashMap<&str, &str> {
    text.split('\n')
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| !name.contains([' ', '\t']))
        .map(|(name, value)| (name, value.trim()))
        .collect()
}

/// The leading number of `13 (ECDSAP256SHA256)`.
fn bind_algorithm(value: &str) -> Result<u8, Error> {
    let num = value.split_once(' ').map_or(value, |(n, _)| n);
    parse_decimal(num, u64::from(u8::MAX))
        .map(|n| n as u8)
        .ok_or_else(|| key_format(format!("Algorithm field {value:?}")))
}

fn bind_field(fields: &HashMap<&str, &str>, name: &str) -> Result<Vec<u8>, Error> {
    let value = fields
        .get(name)
        .ok_or_else(|| key_format(format!("missing {name}")))?;
    base64_std_decode(value).ok_or_else(|| key_format(format!("{name}: illegal base64 data")))
}

fn bind_ed25519(fields: &HashMap<&str, &str>) -> Result<PrivateKey, Error> {
    let seed = bind_field(fields, "PrivateKey")?;
    let seed: [u8; ED25519_SEED_LEN] = seed.as_slice().try_into().map_err(|_| {
        key_format(format!(
            "Ed25519 PrivateKey is {} octets, want {ED25519_SEED_LEN}",
            seed.len()
        ))
    })?;
    Ok(PrivateKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(
        &seed,
    )))
}

fn bind_rsa(fields: &HashMap<&str, &str>) -> Result<PrivateKey, Error> {
    let values = RSA_FIELDS
        .iter()
        .map(|name| bind_field(fields, name))
        .collect::<Result<Vec<_>, _>>()?;
    let [n, e, d, p, q] = values.as_slice() else {
        unreachable!("one value per RSA field");
    };
    let significant = e.iter().skip_while(|&&b| b == 0).count();
    if significant > I64_OCTETS || (significant == I64_OCTETS && e[e.len() - I64_OCTETS] >= 0x80) {
        return Err(key_format("RSA PublicExponent too large"));
    }
    let int = |b: &[u8]| BoxedUint::from_be_slice_vartime(b);
    let key = RsaPrivateKey::from_components(int(n), int(e), int(d), vec![int(p), int(q)])
        .map_err(|err| key_format(format!("RSA key: {err}")))?;
    Ok(PrivateKey::Rsa(Box::new(key)))
}
