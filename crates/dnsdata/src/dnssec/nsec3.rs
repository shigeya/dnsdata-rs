//! NSEC3 and NSEC3PARAM (RFC 5155).

use std::any::Any;

use sha1::{Digest, Sha1};

use super::Error;
use super::canon::number;
use super::error::presentation;
use super::nsec::{covers, covers_type, parse_types, proves_no_data, proves_no_ds};
use crate::codec::hex_decode;
use crate::wire::{Builder, domain_name_to_wire, encode_type_bitmap};
use crate::zone::text::go_to_lower;
use crate::zone::{self, RecordHandler};

/// The one hash algorithm IANA defines for NSEC3 (SHA-1).
pub const NSEC3_HASH_SHA1: u8 = 1;
/// The opt-out flag (RFC 5155 §3.1.2.1).
const OPT_OUT_FLAG: u8 = 0x01;
/// The presentation form of an empty salt.
const NO_SALT: &str = "-";
const BASE32HEX: &str = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
/// Fields before the type list of NSEC3, and the fields of NSEC3PARAM.
const NSEC3_FIXED_FIELDS: usize = 5;
const NSEC3PARAM_FIELDS: usize = 4;
/// The fixed octets of the NSEC3 and NSEC3PARAM RDATA.
const NSEC3_FIXED_RDATA_LEN: usize = 6;
const NSEC3PARAM_FIXED_RDATA_LEN: usize = 5;

/// The RDATA of an NSEC3 record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec3 {
    /// The hash algorithm.
    pub hash_algorithm: u8,
    /// The flags.
    pub flags: u8,
    /// The extra hash iterations.
    pub iterations: u16,
    /// The salt.
    pub salt: Vec<u8>,
    /// The next hashed owner name, raw.
    pub next_hashed_owner: Vec<u8>,
    /// The encoded type bitmap.
    pub type_bitmap: Vec<u8>,
    /// The types of the bitmap, ascending.
    pub covered_types: Vec<u16>,
}

/// The four leading fields NSEC3 and NSEC3PARAM share.
struct Params {
    hash_algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: Vec<u8>,
}

fn parse_params(fields: &[&str], what: &str) -> Result<Params, Error> {
    let field = |i: usize, max: u64, name: &str| number(fields[i], max, &format!("{what} {name}"));
    let hash_algorithm = field(0, u64::from(u8::MAX), "hash-algo")? as u8;
    let flags = field(1, u64::from(u8::MAX), "flags")? as u8;
    let iterations = field(2, u64::from(u16::MAX), "iterations")? as u16;
    let salt = match fields[3] {
        NO_SALT => Vec::new(),
        hex => hex_decode(hex).ok_or_else(|| presentation(format!("{what} salt: invalid hex")))?,
    };
    Ok(Params {
        hash_algorithm,
        flags,
        iterations,
        salt,
    })
}

impl Nsec3 {
    /// Parses the presentation form `hash-algo flags iterations salt|-
    /// next-hashed-owner type…`. Unknown type mnemonics are skipped.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let fields: Vec<&str> = value.split_whitespace().collect();
        if fields.len() < NSEC3_FIXED_FIELDS {
            return Err(presentation(format!("NSEC3: {value:?}")));
        }
        let p = parse_params(&fields, "NSEC3")?;
        let next_hashed_owner = base32hex_decode(fields[4])
            .map_err(|e| presentation(format!("NSEC3 next-hashed-owner: {e}")))?;
        let covered_types = parse_types(fields[NSEC3_FIXED_FIELDS..].iter().copied());
        Ok(Self {
            hash_algorithm: p.hash_algorithm,
            flags: p.flags,
            iterations: p.iterations,
            salt: p.salt,
            next_hashed_owner,
            type_bitmap: encode_type_bitmap(&covered_types),
            covered_types,
        })
    }

    /// Whether the bitmap holds `t`.
    pub fn covers_type(&self, t: u16) -> bool {
        covers_type(&self.covered_types, t)
    }

    /// Whether the opt-out flag is set (RFC 5155 §6).
    pub fn has_opt_out(&self) -> bool {
        self.flags & OPT_OUT_FLAG != 0
    }

    /// Whether `target` falls strictly between `owner_hash` (this
    /// record's owner hash, [`owner_hash_from_name`]) and the next hashed
    /// owner, in octet order (RFC 5155 §6.1); the last NSEC3 of the zone
    /// wraps around.
    pub fn covers_hash(&self, owner_hash: &[u8], target: &[u8]) -> bool {
        covers(
            target.cmp(owner_hash),
            target.cmp(&self.next_hashed_owner),
            self.next_hashed_owner.as_slice().cmp(owner_hash),
        )
    }

    /// As [`super::Nsec::proves_no_data`].
    pub fn proves_no_data(&self, qtype: u16) -> bool {
        proves_no_data(&self.covered_types, qtype)
    }

    /// As [`super::Nsec::proves_no_ds`].
    pub fn proves_no_ds(&self) -> bool {
        proves_no_ds(&self.covered_types)
    }
}

impl RecordHandler for Nsec3 {
    fn wire_body(&self, b: &mut Builder) -> Result<(), zone::Error> {
        let rdlen = NSEC3_FIXED_RDATA_LEN
            + self.salt.len()
            + self.next_hashed_owner.len()
            + self.type_bitmap.len();
        // Lengths truncated as dnsdata-go's integer conversions do.
        b.append_u16(rdlen as u16);
        b.append_u8(self.hash_algorithm);
        b.append_u8(self.flags);
        b.append_u16(self.iterations);
        b.append_u8(self.salt.len() as u8);
        b.append_bytes(&self.salt);
        b.append_u8(self.next_hashed_owner.len() as u8);
        b.append_bytes(&self.next_hashed_owner);
        b.append_bytes(&self.type_bitmap);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The RDATA of an NSEC3PARAM record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec3Param {
    /// The hash algorithm.
    pub hash_algorithm: u8,
    /// The flags.
    pub flags: u8,
    /// The extra hash iterations.
    pub iterations: u16,
    /// The salt.
    pub salt: Vec<u8>,
}

impl Nsec3Param {
    /// Parses the presentation form `hash-algo flags iterations salt|-`.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let fields: Vec<&str> = value.split_whitespace().collect();
        if fields.len() < NSEC3PARAM_FIELDS {
            return Err(presentation(format!("NSEC3PARAM: {value:?}")));
        }
        let p = parse_params(&fields, "NSEC3PARAM")?;
        Ok(Self {
            hash_algorithm: p.hash_algorithm,
            flags: p.flags,
            iterations: p.iterations,
            salt: p.salt,
        })
    }
}

impl RecordHandler for Nsec3Param {
    fn wire_body(&self, b: &mut Builder) -> Result<(), zone::Error> {
        // Lengths truncated as dnsdata-go's integer conversions do.
        b.append_u16((NSEC3PARAM_FIXED_RDATA_LEN + self.salt.len()) as u16);
        b.append_u8(self.hash_algorithm);
        b.append_u8(self.flags);
        b.append_u16(self.iterations);
        b.append_u8(self.salt.len() as u8);
        b.append_bytes(&self.salt);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The hash of the left-most label of an NSEC3 owner name, decoded from
/// base32hex (RFC 5155 §1.3).
pub fn owner_hash_from_name(owner: &str) -> Result<Vec<u8>, Error> {
    let cleaned = owner.strip_suffix('.').unwrap_or(owner);
    if cleaned.is_empty() {
        return Err(presentation("NSEC3 owner is empty"));
    }
    let label = cleaned.split('.').next().unwrap_or_default();
    if label.is_empty() {
        return Err(presentation(format!(
            "NSEC3 owner has no leftmost label: {owner:?}"
        )));
    }
    // dnsdata-go returns this error without the presentation sentinel.
    base32hex_decode(label).map_err(Error::Other)
}

/// The NSEC3 hash of `name` (RFC 5155 §5) with `salt` and `iterations`
/// extra rounds. Only SHA-1 (1) is defined; another algorithm is an
/// unsupported-algorithm error.
pub fn compute_nsec3_hash(
    name: &str,
    algorithm: u8,
    iterations: u16,
    salt: &[u8],
) -> Result<Vec<u8>, Error> {
    if algorithm != NSEC3_HASH_SHA1 {
        return Err(Error::UnsupportedAlgorithm(format!(
            "NSEC3 hash algorithm {algorithm}"
        )));
    }
    let round = |input: &[u8]| {
        let mut h = Sha1::new();
        h.update(input);
        h.update(salt);
        h.finalize().to_vec()
    };
    let mut digest = round(&domain_name_to_wire(&go_to_lower(name))?);
    for _ in 0..iterations {
        digest = round(&digest);
    }
    Ok(digest)
}

/// Decodes base32hex (RFC 4648 §7) as dnsdata-go does: trailing `=`
/// dropped, case folded to upper, leftover bits ignored.
fn base32hex_decode(input: &str) -> Result<Vec<u8>, String> {
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut out = Vec::new();
    for c in input.trim_end_matches('=').chars() {
        let upper = go_to_upper_char(c);
        let value = BASE32HEX
            .find(upper)
            .filter(|_| upper.is_ascii())
            .ok_or_else(|| format!("invalid base32hex character {c:?}"))?;
        acc = (acc << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

/// Go's `unicode.ToUpper` for one character: its upper case when that is
/// a single character, else the character itself.
fn go_to_upper_char(c: char) -> char {
    let mut up = c.to_uppercase();
    match (up.next(), up.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::base32hex;

    #[test]
    fn base32hex_round_trips_and_folds_case() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(base32hex_decode(&base32hex(data)).unwrap(), data);
        }
        assert_eq!(base32hex_decode("cpnmu===").unwrap(), b"foo");
        // Dotless i upper-cases to I, as Go's ToUpper maps it.
        assert_eq!(
            base32hex_decode("\u{131}0").unwrap(),
            base32hex_decode("I0").unwrap()
        );
        assert!(base32hex_decode("W").is_err());
        assert!(base32hex_decode("A=B").is_err());
    }
}
