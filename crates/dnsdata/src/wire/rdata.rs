//! RDATA in presentation form (the right-hand side of a zone-file line).

use super::ip::{IPV4_LENGTH, IPV6_LENGTH, format_ip16, format_ipv4, is_v4_mapped};
use super::rdata_svcb::{decode_svcb, decode_tlsa};
use super::{Error, be16, be32, decode_type_bitmap, parse_domain_name};
use crate::codec::{
    base32hex, base64_std, hex_lower, hex_upper, string_from_octets, utf8_multibyte_prefix,
};
use crate::types::{self, rr_type_name};

const MX_MIN_LENGTH: usize = 3;
const SOA_FIXED_LENGTH: usize = 20;
const SRV_MIN_LENGTH: usize = 7;
const CAA_MIN_LENGTH: usize = 2;
const DNSKEY_FIXED_LENGTH: usize = 4;
const DS_FIXED_LENGTH: usize = 4;
const RRSIG_FIXED_LENGTH: usize = 18;
const NSEC3_MIN_LENGTH: usize = 5;
const NSEC3PARAM_MIN_LENGTH: usize = 5;
/// The salt of NSEC3 / NSEC3PARAM when it is empty.
const EMPTY_SALT: &str = "-";

/// Converts the RDATA of a resource record into its presentation-form
/// value — the value a zone parser reads back.
///
/// `msg` is the whole DNS message, `rr_type` the type code, `rdata` the
/// RDATA (a sub-slice of `msg`) and `rdata_start` its offset in `msg`, so
/// that names in RDATA can follow compression pointers that leave it.
///
/// Types handled: A, AAAA, NS, CNAME, PTR, DNAME, MX, TXT, SOA, SRV, CAA,
/// DNSKEY, CDNSKEY, DS, CDS, RRSIG, NSEC, NSEC3, NSEC3PARAM, TLSA,
/// SMIMEA, SVCB, HTTPS. Anything else is written in the RFC 3597 §5
/// generic form `\# <rdlen> <hex>`, as is TLSA / SVCB RDATA that is
/// malformed or that a zone parser could not read back.
pub fn rdata_to_string(
    msg: &[u8],
    rr_type: u16,
    rdata: &[u8],
    rdata_start: usize,
) -> Result<String, Error> {
    let at = RData {
        msg,
        rdata,
        start: rdata_start,
    };
    match rr_type {
        types::TYPE_A => decode_a(rdata),
        types::TYPE_AAAA => decode_aaaa(rdata),
        types::TYPE_NS | types::TYPE_CNAME | types::TYPE_PTR | types::TYPE_DNAME => {
            at.name(0, "domain name").map(|(n, _)| n)
        }
        types::TYPE_MX => decode_mx(&at),
        types::TYPE_TXT => decode_txt(rdata),
        types::TYPE_SOA => decode_soa(&at),
        types::TYPE_SRV => decode_srv(&at),
        types::TYPE_CAA => decode_caa(rdata),
        types::TYPE_DNSKEY | types::TYPE_CDNSKEY => decode_dnskey(rdata),
        types::TYPE_DS | types::TYPE_CDS => decode_ds(rdata),
        types::TYPE_RRSIG => decode_rrsig(&at),
        types::TYPE_NSEC => decode_nsec(&at),
        types::TYPE_NSEC3 => decode_nsec3(rdata),
        types::TYPE_NSEC3PARAM => decode_nsec3param(rdata),
        types::TYPE_TLSA | types::TYPE_SMIMEA => Ok(decode_tlsa(rdata)),
        types::TYPE_SVCB | types::TYPE_HTTPS => Ok(decode_svcb(rdata)),
        _ => Ok(format_generic_rdata(rdata)),
    }
}

/// The RFC 3597 §5 generic form `\# <rdlen> <hex>` (`\# 0` for empty
/// RDATA). A zone parser accepts it for any type and writes the octets
/// back verbatim.
pub fn format_generic_rdata(rdata: &[u8]) -> String {
    if rdata.is_empty() {
        return "\\# 0".to_owned();
    }
    format!("\\# {} {}", rdata.len(), hex_lower(rdata))
}

/// RDATA located in its message.
struct RData<'a> {
    msg: &'a [u8],
    rdata: &'a [u8],
    start: usize,
}

impl RData<'_> {
    /// The offset just past the RDATA in the message, or an error when the
    /// RDATA does not lie within the message.
    fn end(&self) -> Result<usize, Error> {
        self.start
            .checked_add(self.rdata.len())
            .filter(|&end| end <= self.msg.len())
            .ok_or_else(|| {
                Error::RData(format!(
                    "rdata at offset {} ({} octets) outside the {}-octet message",
                    self.start,
                    self.rdata.len(),
                    self.msg.len()
                ))
            })
    }

    /// The name at `offset` into the RDATA, and the message offset after
    /// it. The name may follow compression pointers out of the RDATA, but
    /// as it appears in the RDATA it must end within it.
    fn name(&self, offset: usize, what: &str) -> Result<(String, usize), Error> {
        // end() first: once the RDATA lies within the message, start +
        // offset (offset never past the RDATA) cannot overflow.
        self.end()?;
        self.name_at(self.start + offset, what)
    }

    /// [`Self::name`] at message offset `pos`.
    fn name_at(&self, pos: usize, what: &str) -> Result<(String, usize), Error> {
        let end = self.end()?;
        let (name, next) =
            parse_domain_name(self.msg, pos).map_err(|e| Error::RData(format!("{what}: {e}")))?;
        if next > end {
            return Err(Error::RData(format!("{what} extends past rdata")));
        }
        Ok((name, next))
    }

    /// The message octets from `from` (within the RDATA) to its end.
    fn tail(&self, from: usize) -> Result<&[u8], Error> {
        Ok(&self.msg[from..self.end()?])
    }
}

fn too_short(what: &str, len: usize) -> Error {
    Error::RData(format!("{what} rdata length {len}"))
}

fn decode_a(rdata: &[u8]) -> Result<String, Error> {
    let a: &[u8; IPV4_LENGTH] = rdata.try_into().map_err(|_| {
        Error::RData(format!(
            "A rdata length {}, want {IPV4_LENGTH}",
            rdata.len()
        ))
    })?;
    Ok(format_ipv4(a))
}

fn decode_aaaa(rdata: &[u8]) -> Result<String, Error> {
    let a: &[u8; IPV6_LENGTH] = rdata.try_into().map_err(|_| {
        Error::RData(format!(
            "AAAA rdata length {}, want {IPV6_LENGTH}",
            rdata.len()
        ))
    })?;
    if is_v4_mapped(a) {
        // format_ip16 would write it as an IPv4 address.
        return Ok(format!("::ffff:{:x}:{:x}", be16(a, 12), be16(a, 14)));
    }
    Ok(format_ip16(a))
}

fn decode_mx(at: &RData<'_>) -> Result<String, Error> {
    if at.rdata.len() < MX_MIN_LENGTH {
        return Err(too_short("MX", at.rdata.len()));
    }
    let (exchange, _) = at.name(2, "MX exchange")?;
    Ok(format!("{} {exchange}", be16(at.rdata, 0)))
}

fn decode_txt(rdata: &[u8]) -> Result<String, Error> {
    let mut parts = Vec::new();
    let mut pos = 0;
    while pos < rdata.len() {
        let l = usize::from(rdata[pos]);
        pos += 1;
        let s = rdata
            .get(pos..pos + l)
            .ok_or_else(|| Error::RData("TXT character-string truncated".to_owned()))?;
        parts.push(txt_quote(s));
        pos += l;
    }
    Ok(parts.join(" "))
}

/// `s` as a quoted RFC 1035 §5.1 <character-string>: `"` and `\` are
/// backslash-escaped, printable ASCII and valid UTF-8 are kept, and every
/// other octet is written as `\DDD`.
pub(crate) fn txt_quote(s: &[u8]) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if c == b'"' || c == b'\\' {
            out.push('\\');
            out.push(char::from(c));
        } else if (0x20..0x7f).contains(&c) {
            out.push(char::from(c));
        } else if let Some(utf8) = utf8_multibyte_prefix(&s[i..]) {
            out.push_str(utf8);
            i += utf8.len();
            continue;
        } else {
            out.push_str(&format!("\\{c:03}"));
        }
        i += 1;
    }
    out.push('"');
    out
}

fn decode_soa(at: &RData<'_>) -> Result<String, Error> {
    let (mname, next) = at.name(0, "SOA mname")?;
    let (rname, next) = at.name_at(next, "SOA rname")?;
    let fixed = at
        .tail(next)?
        .get(..SOA_FIXED_LENGTH)
        .ok_or_else(|| Error::RData("SOA fixed fields truncated".to_owned()))?;
    let [serial, refresh, retry, expire, minimum] = [0, 4, 8, 12, 16].map(|off| be32(fixed, off));
    Ok(format!(
        "{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    ))
}

fn decode_srv(at: &RData<'_>) -> Result<String, Error> {
    if at.rdata.len() < SRV_MIN_LENGTH {
        return Err(too_short("SRV", at.rdata.len()));
    }
    let (target, _) = at.name(6, "SRV target")?;
    let [priority, weight, port] = [0, 2, 4].map(|off| be16(at.rdata, off));
    Ok(format!("{priority} {weight} {port} {target}"))
}

fn decode_caa(rdata: &[u8]) -> Result<String, Error> {
    if rdata.len() < CAA_MIN_LENGTH {
        return Err(too_short("CAA", rdata.len()));
    }
    let tag_len = usize::from(rdata[1]);
    let tag = rdata
        .get(2..2 + tag_len)
        .ok_or_else(|| Error::RData("CAA tag truncated".to_owned()))?;
    if tag.is_empty() || !tag.iter().all(u8::is_ascii_graphic) {
        return Ok(format_generic_rdata(rdata)); // the zone parser would not read the tag back
    }
    let value = &rdata[2 + tag_len..];
    Ok(format!(
        "{} {} {}",
        rdata[0],
        string_from_octets(tag),
        txt_quote(value)
    ))
}

fn decode_dnskey(rdata: &[u8]) -> Result<String, Error> {
    if rdata.len() < DNSKEY_FIXED_LENGTH {
        return Err(too_short("DNSKEY", rdata.len()));
    }
    Ok(format!(
        "{} {} {} {}",
        be16(rdata, 0),
        rdata[2],
        rdata[3],
        base64_std(&rdata[DNSKEY_FIXED_LENGTH..])
    ))
}

fn decode_ds(rdata: &[u8]) -> Result<String, Error> {
    if rdata.len() < DS_FIXED_LENGTH {
        return Err(too_short("DS", rdata.len()));
    }
    Ok(format!(
        "{} {} {} {}",
        be16(rdata, 0),
        rdata[2],
        rdata[3],
        hex_lower(&rdata[DS_FIXED_LENGTH..])
    ))
}

fn decode_rrsig(at: &RData<'_>) -> Result<String, Error> {
    let r = at.rdata;
    if r.len() < RRSIG_FIXED_LENGTH {
        return Err(too_short("RRSIG", r.len()));
    }
    let (signer, next) = at.name(RRSIG_FIXED_LENGTH, "RRSIG signer")?;
    let signature = at.tail(next)?;
    Ok(format!(
        "{} {} {} {} {} {} {} {signer} {}",
        rr_type_name(be16(r, 0)),
        r[2],
        r[3],
        be32(r, 4),
        be32(r, 8),
        be32(r, 12),
        be16(r, 16),
        base64_std(signature)
    ))
}

fn decode_nsec(at: &RData<'_>) -> Result<String, Error> {
    let (next_domain, next) = at.name(0, "NSEC next")?;
    let bitmap = at.tail(next)?;
    let rr_types =
        decode_type_bitmap(bitmap).map_err(|e| Error::RData(format!("NSEC bitmap: {e}")))?;
    let mut parts = vec![next_domain];
    parts.extend(rr_types.into_iter().map(rr_type_name));
    Ok(parts.join(" "))
}

/// The salt as NSEC3 / NSEC3PARAM write it: upper-case hex, or `-`.
fn salt_text(salt: &[u8]) -> String {
    if salt.is_empty() {
        EMPTY_SALT.to_owned()
    } else {
        hex_upper(salt)
    }
}

fn decode_nsec3(rdata: &[u8]) -> Result<String, Error> {
    if rdata.len() < NSEC3_MIN_LENGTH {
        return Err(too_short("NSEC3", rdata.len()));
    }
    let salt_len = usize::from(rdata[4]);
    let mut pos = NSEC3_MIN_LENGTH;
    let salt = rdata
        .get(pos..pos + salt_len)
        .ok_or_else(|| Error::RData("NSEC3 salt truncated".to_owned()))?;
    pos += salt_len;
    let next_len = usize::from(
        *rdata
            .get(pos)
            .ok_or_else(|| Error::RData("NSEC3 next-hash length missing".to_owned()))?,
    );
    pos += 1;
    let next_hash = rdata
        .get(pos..pos + next_len)
        .ok_or_else(|| Error::RData("NSEC3 next-hash truncated".to_owned()))?;
    pos += next_len;
    let rr_types = decode_type_bitmap(&rdata[pos..])
        .map_err(|e| Error::RData(format!("NSEC3 bitmap: {e}")))?;
    let mut parts = vec![
        rdata[0].to_string(),
        rdata[1].to_string(),
        be16(rdata, 2).to_string(),
        salt_text(salt),
        base32hex(next_hash),
    ];
    parts.extend(rr_types.into_iter().map(rr_type_name));
    Ok(parts.join(" "))
}

fn decode_nsec3param(rdata: &[u8]) -> Result<String, Error> {
    if rdata.len() < NSEC3PARAM_MIN_LENGTH {
        return Err(too_short("NSEC3PARAM", rdata.len()));
    }
    let salt_len = usize::from(rdata[4]);
    let salt = rdata
        .get(NSEC3PARAM_MIN_LENGTH..NSEC3PARAM_MIN_LENGTH + salt_len)
        .ok_or_else(|| Error::RData("NSEC3PARAM salt truncated".to_owned()))?;
    Ok(format!(
        "{} {} {} {}",
        rdata[0],
        rdata[1],
        be16(rdata, 2),
        salt_text(salt)
    ))
}
