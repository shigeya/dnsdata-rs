//! The RDATA encoders built into [`super::ResourceRecord::wire_body`]:
//! A, AAAA, NS / CNAME / PTR / DNAME, SOA, MX, TXT, SRV and CAA.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::Error;
use super::error::rdata;
use super::text::{first_field, first_token, is_digits, parse_decimal, take_token};
use crate::wire::{Builder, domain_name_to_wire};

/// The longest character-string (RFC 1035 §3.3).
const MAX_CHARACTER_STRING: usize = 255;
/// SOA RDATA after the two names: five 32-bit fields.
const SOA_COUNTERS_LENGTH: usize = 4 * 5;

/// `n` as a 16-bit length, wrapping as Go's `uint16(n)` does.
pub(super) fn len16(n: usize) -> u16 {
    (n & 0xffff) as u16
}

fn name_wire(name: &str, what: &str) -> Result<Vec<u8>, Error> {
    domain_name_to_wire(name).map_err(|e| rdata(format!("{what}: {e}")))
}

pub(super) fn write_a(b: &mut Builder, value: &str) -> Result<(), Error> {
    let v4: Ipv4Addr = value
        .trim()
        .parse()
        .map_err(|_| rdata(format!("invalid A address {value:?}")))?;
    b.append_u16(4);
    b.append_bytes(&v4.octets());
    Ok(())
}

pub(super) fn write_aaaa(b: &mut Builder, value: &str) -> Result<(), Error> {
    let v6: Ipv6Addr = first_field(value)
        .parse()
        .map_err(|_| rdata(format!("invalid AAAA address {value:?}")))?;
    b.append_u16(16);
    b.append_bytes(&v6.octets());
    Ok(())
}

/// NS / CNAME / PTR / DNAME: a single uncompressed domain name (RFC 1035
/// §§3.3.11, 3.3.1, 3.3.12; RFC 6672 §2.1).
pub(super) fn write_single_name(b: &mut Builder, value: &str) -> Result<(), Error> {
    let name = first_field(value);
    if name.is_empty() {
        return Err(rdata("missing domain name"));
    }
    let wn = name_wire(name, "domain name")?;
    b.append_u16(len16(wn.len()));
    b.append_bytes(&wn);
    Ok(())
}

/// `digits` as the field named `what`. A number that the field does not hold
/// is an error: it would be written as another one (UF-049).
fn number<T: TryFrom<u64>>(digits: &str, max: T, what: &str) -> Result<T, Error>
where
    u64: From<T>,
{
    parse_decimal(digits, max.into())
        .and_then(|n| T::try_from(n).ok())
        .ok_or_else(|| rdata(format!("{what} {digits:?} is out of range")))
}

/// `^(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)(?:\s|$)`.
fn soa_fields(value: &str) -> Option<([&str; 2], [&str; 5])> {
    let (mname, rest) = take_token(value)?;
    let (rname, mut rest) = take_token(rest)?;
    let mut counters = [""; 5];
    for slot in counters.iter_mut().take(4) {
        let (tok, r) = take_token(rest)?;
        if !is_digits(tok) {
            return None;
        }
        *slot = tok;
        rest = r;
    }
    counters[4] = first_token(rest).filter(|t| is_digits(t))?;
    Some(([mname, rname], counters))
}

pub(super) fn write_soa(b: &mut Builder, value: &str) -> Result<(), Error> {
    let ([mname, rname], counters) =
        soa_fields(value).ok_or_else(|| rdata(format!("malformed SOA rdata {value:?}")))?;
    let mname = name_wire(mname, "SOA mname")?;
    let rname = name_wire(rname, "SOA rname")?;
    let mut numbers = [0u32; 5];
    for (slot, digits) in numbers.iter_mut().zip(counters) {
        *slot = number(digits, u32::MAX, "SOA counter")?;
    }
    b.append_u16(len16(mname.len() + rname.len() + SOA_COUNTERS_LENGTH));
    b.append_bytes(&mname);
    b.append_bytes(&rname);
    for n in numbers {
        b.append_u32(n);
    }
    Ok(())
}

/// `^(\d+)\s+(\S+)`.
pub(super) fn write_mx(b: &mut Builder, value: &str) -> Result<(), Error> {
    let malformed = || rdata(format!("malformed MX rdata {value:?}"));
    let (pref, rest) = take_token(value).ok_or_else(malformed)?;
    let exchange = first_token(rest).ok_or_else(malformed)?;
    if !is_digits(pref) {
        return Err(malformed());
    }
    let pref = number(pref, u16::MAX, "MX preference")?;
    let exchange = name_wire(exchange, "MX exchange")?;
    b.append_u16(len16(2 + exchange.len()));
    b.append_u16(pref);
    b.append_bytes(&exchange);
    Ok(())
}

/// `^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)`.
pub(super) fn write_srv(b: &mut Builder, value: &str) -> Result<(), Error> {
    let malformed = || rdata(format!("malformed SRV rdata {value:?}"));
    let mut rest = value;
    let mut numbers = [0u16; 3];
    for slot in &mut numbers {
        let (tok, r) = take_token(rest).ok_or_else(malformed)?;
        if !is_digits(tok) {
            return Err(malformed());
        }
        *slot = number(tok, u16::MAX, "SRV number")?;
        rest = r;
    }
    let target = first_token(rest).ok_or_else(malformed)?;
    let target = name_wire(target, "SRV target")?;
    b.append_u16(len16(6 + target.len()));
    for n in numbers {
        b.append_u16(n);
    }
    b.append_bytes(&target);
    Ok(())
}

/// `<flags> <tag> <value>` (`^(\d+)\s+(\S+)\s+(.*)$`); the value is one
/// character-string, quoted or bare, with the escapes of TXT.
pub(super) fn write_caa(b: &mut Builder, value: &str) -> Result<(), Error> {
    let malformed = || rdata(format!("malformed CAA rdata {value:?}"));
    let (flags, rest) = take_token(value).ok_or_else(malformed)?;
    let (tag, rest) = take_token(rest).ok_or_else(malformed)?;
    if !is_digits(flags) || rest.contains('\n') {
        return Err(malformed());
    }
    let flags = number(flags, u8::MAX, "CAA flags")?;
    if !tag.is_ascii() {
        return Err(rdata(format!(
            "CAA tag {tag:?} has a character outside ASCII"
        )));
    }
    let strs = parse_txt_value(rest)?;
    let [val] = strs.as_slice() else {
        return Err(rdata(format!(
            "CAA value is not one character-string: {value:?}"
        )));
    };
    b.append_u16(len16(2 + tag.len() + val.len()));
    b.append_u8(flags);
    b.append_u8((tag.len() & 0xff) as u8);
    b.append_bytes(tag.as_bytes());
    b.append_bytes(val);
    Ok(())
}

/// One or more character-strings, each after a length octet and broken
/// at 255 octets (RFC 1035 §3.3.14).
pub(super) fn write_txt(b: &mut Builder, value: &str) -> Result<(), Error> {
    let strs = parse_txt_value(value)?;
    let mut chunks: Vec<&[u8]> = Vec::new();
    if strs.is_empty() {
        chunks.push(&[]);
    }
    for s in &strs {
        if s.is_empty() {
            chunks.push(&[]);
        }
        chunks.extend(s.chunks(MAX_CHARACTER_STRING));
    }
    let total: usize = chunks.iter().map(|c| 1 + c.len()).sum();
    b.append_u16(len16(total));
    for c in chunks {
        b.append_u8((c.len() & 0xff) as u8);
        b.append_bytes(c);
    }
    Ok(())
}

pub(super) fn is_txt_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

/// Splits a TXT presentation value into its character-strings: quoted
/// strings and bare whitespace-delimited tokens, both with the RFC 1035
/// §5.1 escapes (`\DDD` is one octet, `\X` is X). A `\DDD` above 255 is
/// an error.
pub(super) fn parse_txt_value(value: &str) -> Result<Vec<Vec<u8>>, Error> {
    let v = value.as_bytes();
    let n = v.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        while i < n && is_txt_space(v[i]) {
            i += 1;
        }
        if i >= n {
            break;
        }
        let quoted = v[i] == b'"';
        if quoted {
            i += 1;
        }
        let mut s = Vec::new();
        while i < n {
            let c = v[i];
            if (quoted && c == b'"') || (!quoted && is_txt_space(c)) {
                break;
            }
            if c != b'\\' || i + 1 >= n {
                s.push(c);
                i += 1;
                continue;
            }
            let (octet, width) = parse_txt_escape(&v[i + 1..])?;
            s.push(octet);
            i += 1 + width;
        }
        if quoted && i < n {
            i += 1; // closing quote
        }
        out.push(s);
    }
    Ok(out)
}

/// The escape after a backslash: three decimal digits are one octet,
/// anything else is taken literally. Returns the octet and the octets
/// consumed. `s` is not empty.
fn parse_txt_escape(s: &[u8]) -> Result<(u8, usize), Error> {
    if let Some(d) = s.get(..3)
        && d.iter().all(u8::is_ascii_digit)
    {
        let v = d.iter().fold(0u32, |acc, c| acc * 10 + u32::from(c - b'0'));
        return u8::try_from(v)
            .map(|o| (o, 3))
            .map_err(|_| rdata(format!("\\{} is not an octet", String::from_utf8_lossy(d))));
    }
    Ok((s[0], 1))
}

/// Splits RDATA made of RFC 1035 §3.3 character-strings.
pub(super) fn split_character_strings(data: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let n = usize::from(data[pos]);
        pos += 1;
        let s = data
            .get(pos..pos + n)
            .ok_or_else(|| rdata("character-string truncated"))?;
        out.push(s.to_vec());
        pos += n;
    }
    Ok(out)
}
