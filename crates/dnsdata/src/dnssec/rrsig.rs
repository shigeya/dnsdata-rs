//! RRSIG (RFC 4034 §3).

use std::any::Any;

use super::canon::{number, rrsig_label_count};
use super::error::presentation;
use super::{Dnskey, Error};
use crate::codec::{base64_std, base64_std_decode};
use crate::types::{rr_type_name, string_to_rr_type};
use crate::wire::{self, Builder, domain_name_to_wire};
use crate::zone::text::{is_digits, parse_decimal, strip_ascii_whitespace, take_token};
use crate::zone::{self, RecordHandler};

/// The fields before the signature in presentation form.
const FIELDS_BEFORE_SIGNATURE: usize = 8;
/// The length of the `YYYYMMDDHHmmSS` form (RFC 4034 §3.2).
const DATETIME_LEN: usize = 14;
const SECONDS_PER_DAY: i64 = 86_400;

/// The RDATA of an RRSIG record. Inception and expiration are Unix
/// seconds; [`Rrsig::parse`] accepts both presentation forms of RFC 4034
/// §3.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rrsig {
    /// The type covered.
    pub type_covered: u16,
    /// The algorithm.
    pub algorithm: u8,
    /// The label count of the signed owner name.
    pub labels: u8,
    /// The original TTL.
    pub original_ttl: u32,
    /// The signature expiration, Unix seconds.
    pub expire: i64,
    /// The signature inception, Unix seconds.
    pub inception: i64,
    /// The key tag of the signing key.
    pub key_tag: u16,
    /// The signer's name.
    pub signer: String,
    /// The signature.
    pub signature: Vec<u8>,
}

impl Rrsig {
    /// An RRSIG prepared for signing the (`owner`, `type_covered`) RRset
    /// with `key`, the signature still empty (dnsdata-go `NewRRSig`). The
    /// signer is the key's owner name; the label count follows RFC 4034
    /// §3.1.3, without the root and without a leading wildcard (Go's
    /// `NewRRSig` counts the dots, which differs for those two).
    pub fn new(
        owner: &str,
        original_ttl: u32,
        type_covered: u16,
        inception: i64,
        expire: i64,
        key: &Dnskey,
    ) -> Self {
        Self {
            type_covered,
            algorithm: key.algorithm,
            labels: rrsig_label_count(owner),
            original_ttl,
            expire,
            inception,
            key_tag: key.key_tag,
            signer: key.label().to_owned(),
            signature: Vec::new(),
        }
    }

    /// Parses the presentation form `type algorithm labels ttl expire
    /// inception key-tag signer base64` (the base64 may be split by
    /// whitespace). Malformed text is a presentation-form error.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let malformed = || presentation(format!("RRSIG: {value:?}"));
        let mut rest = value.trim();
        let mut f = [""; FIELDS_BEFORE_SIGNATURE];
        for slot in &mut f {
            let (token, after) = take_token(rest).ok_or_else(malformed)?;
            *slot = token;
            rest = after;
        }
        let numeric = [f[1], f[2], f[3], f[6]];
        if !numeric.iter().all(|t| is_digits(t)) || rest.is_empty() || rest.contains('\n') {
            return Err(malformed());
        }
        let type_covered = string_to_rr_type(f[0])
            .map_err(|e| presentation(format!("RRSIG type-covered {:?}: {e}", f[0])))?;
        let signature = base64_std_decode(&strip_ascii_whitespace(rest))
            .ok_or_else(|| presentation("RRSIG signature base64: invalid base64"))?;
        Ok(Self {
            type_covered,
            algorithm: number(f[1], u64::from(u8::MAX), "RRSIG algorithm")? as u8,
            labels: number(f[2], u64::from(u8::MAX), "RRSIG labels")? as u8,
            original_ttl: number(f[3], u64::from(u32::MAX), "RRSIG original-TTL")? as u32,
            expire: parse_datetime(f[4])
                .ok_or_else(|| presentation(format!("RRSIG expire {:?}", f[4])))?,
            inception: parse_datetime(f[5])
                .ok_or_else(|| presentation(format!("RRSIG inception {:?}", f[5])))?,
            key_tag: number(f[6], u64::from(u16::MAX), "RRSIG key-tag")? as u16,
            signer: f[7].to_owned(),
            signature,
        })
    }

    /// The RDATA without the signature (RFC 4034 §3.1.8.1): the prefix of
    /// the data a signature covers.
    pub fn rdata_digest_target(&self) -> Result<Vec<u8>, Error> {
        Ok(self.signed_prefix()?)
    }

    /// [`Self::rdata_digest_target`] with the name error as it is.
    fn signed_prefix(&self) -> Result<Vec<u8>, wire::Error> {
        let signer = domain_name_to_wire(&self.signer)?;
        let mut b = Builder::new();
        b.append_u16(self.type_covered);
        b.append_u8(self.algorithm);
        b.append_u8(self.labels);
        b.append_u32(self.original_ttl);
        // The low 32 bits, as dnsdata-go's uint32 conversion gives them.
        b.append_u32(self.expire as u32);
        b.append_u32(self.inception as u32);
        b.append_u16(self.key_tag);
        b.append_bytes(&signer);
        Ok(b.into_bytes())
    }

    /// The presentation form, with inception and expiration as Unix
    /// seconds (as dnsdata-go and dnsdata-js write them).
    pub fn value_string(&self) -> String {
        format!(
            "{} {} {} {} {} {} {} {} {}",
            rr_type_name(self.type_covered),
            self.algorithm,
            self.labels,
            self.original_ttl,
            self.expire,
            self.inception,
            self.key_tag,
            self.signer,
            base64_std(&self.signature)
        )
    }
}

impl RecordHandler for Rrsig {
    fn wire_body(&self, b: &mut Builder) -> Result<(), zone::Error> {
        let target = self.signed_prefix().map_err(zone::Error::Name)?;
        // Truncated to 16 bits as dnsdata-go's uint16 conversion does.
        b.append_u16((target.len() + self.signature.len()) as u16);
        b.append_bytes(&target);
        b.append_bytes(&self.signature);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// A signature time in either form of RFC 4034 §3.2: `YYYYMMDDHHmmSS`
/// in UTC (Go `time.Parse("20060102150405")`, which checks each field's
/// range), or decimal Unix seconds. Always a value the 32-bit field holds: a
/// date outside its range would be signed as one 2^32 seconds away.
fn parse_datetime(s: &str) -> Option<i64> {
    if s.len() != DATETIME_LEN {
        return parse_decimal(s, u64::from(u32::MAX)).map(|v| v as i64);
    }
    if !is_digits(s) {
        return None;
    }
    let field = |from: usize, to: usize| s[from..to].parse::<i64>().ok();
    let (year, month, day) = (field(0, 4)?, field(4, 6)?, field(6, 8)?);
    let (hour, minute, second) = (field(8, 10)?, field(10, 12)?, field(12, 14)?);
    let valid = (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    if !valid {
        return None;
    }
    let seconds =
        days_from_civil(year, month, day) * SECONDS_PER_DAY + hour * 3600 + minute * 60 + second;
    u32::try_from(seconds).ok().map(i64::from)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if is_leap_year(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's
/// `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datetime_forms() {
        assert_eq!(parse_datetime("20121201000000"), Some(1_354_320_000));
        assert_eq!(parse_datetime("19700101000000"), Some(0));
        assert_eq!(parse_datetime("20240229235959"), Some(1_709_251_199));
        assert_eq!(parse_datetime("00000101000000"), None);
        assert_eq!(parse_datetime("1354320000"), Some(1_354_320_000));
        assert_eq!(parse_datetime("4294967295"), Some(4_294_967_295));
        for bad in [
            "4294967296",
            "20230229000000", // not a leap year
            "20121301000000",
            "20121200000000",
            "20121201240000",
            "20121201006000",
            "20121201000060",
            "2012120100000x",
            "-1",
            "",
        ] {
            assert_eq!(parse_datetime(bad), None, "{bad:?}");
        }
    }
}
