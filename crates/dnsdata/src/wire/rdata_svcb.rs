//! TLSA / SMIMEA and SVCB / HTTPS RDATA in presentation form.

use super::be16;
use super::ip::{IPV4_LENGTH, IPV6_LENGTH, format_ip16, format_ipv4, is_v4_mapped};
use super::name::name_octets_to_wire;
use super::name_decompress::parse_domain_name_octets;
use super::rdata::format_generic_rdata;
use crate::codec::{base64_std, hex_lower, string_from_octets};

/// usage(1) + selector(1) + matching type(1).
const TLSA_FIXED_LENGTH: usize = 3;

/// SvcParamKeys with a value format of their own (RFC 9460 §14.3.2).
const SVC_KEY_MANDATORY: u16 = 0;
const SVC_KEY_ALPN: u16 = 1;
const SVC_KEY_NO_DEFAULT_ALPN: u16 = 2;
const SVC_KEY_PORT: u16 = 3;
const SVC_KEY_IPV4HINT: u16 = 4;
const SVC_KEY_ECH: u16 = 5;
const SVC_KEY_IPV6HINT: u16 = 6;

/// The RFC 9460 §14.3.2 mnemonics, indexed by key; any other key is
/// `keyNNNNN`.
const SVC_PARAM_KEY_NAMES: [&str; 7] = [
    "mandatory",
    "alpn",
    "no-default-alpn",
    "port",
    "ipv4hint",
    "ech",
    "ipv6hint",
];

/// SvcPriority(2) + the root label(1).
const SVCB_MIN_LENGTH: usize = 3;
/// SvcParamKey(2) + SvcParamValueLength(2).
const SVC_PARAM_HEADER_LENGTH: usize = 4;
const SVC_MANDATORY_KEY_LENGTH: usize = 2;
const SVC_PORT_LENGTH: usize = 2;
/// Octets that would end a token in a zone file.
const ZONE_WHITESPACE: &[u8] = b" \t\r\n";

/// TLSA / SMIMEA (RFC 6698 §2.2, RFC 8162 §2) as `usage selector
/// matching-type hex`. RDATA without certificate data has no such form
/// and stays generic.
pub(crate) fn decode_tlsa(rdata: &[u8]) -> String {
    if rdata.len() <= TLSA_FIXED_LENGTH {
        return format_generic_rdata(rdata);
    }
    format!(
        "{} {} {} {}",
        rdata[0],
        rdata[1],
        rdata[2],
        hex_lower(&rdata[TLSA_FIXED_LENGTH..])
    )
}

/// SVCB / HTTPS (RFC 9460 §2.1) as `priority target key=value ...`, in
/// the form a zone parser reads. RDATA that form would not reproduce
/// octet for octet (malformed, keys out of order, a target the parser
/// would rewrite, a value with no plain form) stays generic, so one bad
/// record does not fail a whole response.
pub(crate) fn decode_svcb(rdata: &[u8]) -> String {
    svcb_presentation(rdata).unwrap_or_else(|| format_generic_rdata(rdata))
}

fn svcb_presentation(rdata: &[u8]) -> Option<String> {
    if rdata.len() < SVCB_MIN_LENGTH {
        return None;
    }
    let (target, mut pos) = parse_domain_name_octets(rdata, 2).ok()?;
    if !svcb_target_is_plain(&target, &rdata[2..pos]) {
        return None;
    }
    let mut parts = vec![be16(rdata, 0).to_string(), string_from_octets(&target)];
    let mut prev_key: Option<u16> = None;
    while pos < rdata.len() {
        if pos + SVC_PARAM_HEADER_LENGTH > rdata.len() {
            return None;
        }
        let key = be16(rdata, pos);
        let n = usize::from(be16(rdata, pos + 2));
        pos += SVC_PARAM_HEADER_LENGTH;
        if pos + n > rdata.len() || prev_key.is_some_and(|p| key <= p) {
            return None;
        }
        parts.push(svc_param_string(key, &rdata[pos..pos + n])?);
        prev_key = Some(key);
        pos += n;
    }
    Some(parts.join(" "))
}

/// Whether a zone parser turns `target` back into `raw`: it does not
/// follow compression, splits on whitespace, and keeps the target's case.
fn svcb_target_is_plain(target: &[u8], raw: &[u8]) -> bool {
    if target.iter().any(|b| ZONE_WHITESPACE.contains(b)) {
        return false;
    }
    name_octets_to_wire(target, false).is_ok_and(|encoded| encoded == raw)
}

fn svc_param_key_name(key: u16) -> String {
    SVC_PARAM_KEY_NAMES
        .get(usize::from(key))
        .map_or_else(|| format!("key{key}"), |n| (*n).to_owned())
}

/// One SvcParam as `key` or `key=value`; `None` when the parser would not
/// read the result back as `v`.
fn svc_param_string(key: u16, v: &[u8]) -> Option<String> {
    let name = svc_param_key_name(key);
    if key == SVC_KEY_NO_DEFAULT_ALPN {
        return v.is_empty().then_some(name);
    }
    if v.is_empty() {
        let is_unnamed = usize::from(key) >= SVC_PARAM_KEY_NAMES.len();
        return is_unnamed.then_some(name);
    }
    svc_param_value(key, v).map(|value| format!("{name}={value}"))
}

fn svc_param_value(key: u16, v: &[u8]) -> Option<String> {
    match key {
        SVC_KEY_MANDATORY => svc_mandatory_value(v),
        SVC_KEY_ALPN => svc_alpn_value(v),
        SVC_KEY_PORT => (v.len() == SVC_PORT_LENGTH).then(|| be16(v, 0).to_string()),
        SVC_KEY_IPV4HINT => svc_addr_value(v, IPV4_LENGTH),
        SVC_KEY_ECH => Some(base64_std(v)),
        SVC_KEY_IPV6HINT => svc_addr_value(v, IPV6_LENGTH),
        _ => Some(svc_char_string(v)),
    }
}

/// The value of a key without a format of its own as a quoted
/// character-string (RFC 9460 §2.1). An octet that is not printable ASCII,
/// a space too, is `\DDD`.
fn svc_char_string(v: &[u8]) -> String {
    let chars: String = v
        .iter()
        .map(|&c| match c {
            b'"' | b'\\' => format!("\\{}", char::from(c)),
            b'!'..=b'~' => char::from(c).to_string(),
            _ => format!("\\{c:03}"),
        })
        .collect();
    format!("\"{chars}\"")
}

/// Comma-separated key names (RFC 9460 §8). The parser sorts them, so
/// they must already be in order.
fn svc_mandatory_value(v: &[u8]) -> Option<String> {
    if !v.len().is_multiple_of(SVC_MANDATORY_KEY_LENGTH) {
        return None;
    }
    let keys: Vec<u16> = v
        .as_chunks::<SVC_MANDATORY_KEY_LENGTH>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();
    if keys.windows(2).any(|w| w[1] < w[0]) {
        return None;
    }
    let names: Vec<String> = keys.into_iter().map(svc_param_key_name).collect();
    Some(names.join(","))
}

/// Comma-separated ALPN ids (RFC 9460 §7.1.1), written without escapes:
/// every id must be non-empty printable ASCII without `,`, `"` or `\`.
fn svc_alpn_value(v: &[u8]) -> Option<String> {
    let mut ids = Vec::new();
    let mut pos = 0;
    while pos < v.len() {
        let n = usize::from(v[pos]);
        pos += 1;
        if n == 0 {
            return None;
        }
        let id = v.get(pos..pos + n)?;
        let is_plain = id
            .iter()
            .all(|&c| c > b' ' && c < 0x7f && c != b',' && c != b'"' && c != b'\\');
        if !is_plain {
            return None;
        }
        ids.push(string_from_octets(id));
        pos += n;
    }
    Some(ids.join(","))
}

/// Comma-separated addresses of `size` octets each (RFC 9460 §7.4). The
/// parser rejects IPv4-mapped IPv6 addresses.
fn svc_addr_value(v: &[u8], size: usize) -> Option<String> {
    if !v.len().is_multiple_of(size) {
        return None;
    }
    let mut addrs = Vec::with_capacity(v.len() / size);
    for chunk in v.chunks_exact(size) {
        let text = if let Ok(a) = <&[u8; IPV4_LENGTH]>::try_from(chunk) {
            format_ipv4(a)
        } else {
            let a = <&[u8; IPV6_LENGTH]>::try_from(chunk).ok()?;
            if is_v4_mapped(a) {
                return None;
            }
            format_ip16(a)
        };
        addrs.push(text);
    }
    Some(addrs.join(","))
}
