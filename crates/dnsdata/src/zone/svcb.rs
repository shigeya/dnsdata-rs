//! SVCB (RFC 9460 §2, type 64) and HTTPS (§9.1, type 65): one wire and
//! presentation format.

use std::any::Any;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::builtin::{is_txt_space, len16, parse_txt_value};
use super::error::{presentation, rdata};
use super::registry::RecordHandler;
use super::text::parse_decimal;
use super::{Error, ResourceRecord};
use crate::codec::base64_std_decode;
use crate::wire::{Builder, be16, domain_name_to_wire_preserve_case, parse_domain_name};

const U16_MAX: u64 = 0xffff;
/// Priority and the first octet of the target name.
const SVCB_MIN_LENGTH: usize = 3;
/// SvcParamKey and SvcParamValue length.
const PARAM_HEADER_LENGTH: usize = 4;
/// The prefix of the numeric form of an SvcParamKey (`key65333`).
const NUMERIC_KEY_PREFIX: &str = "key";

/// `mandatory` (RFC 9460 §14.3.2).
pub const SVC_KEY_MANDATORY: u16 = 0;
/// `alpn`.
pub const SVC_KEY_ALPN: u16 = 1;
/// `no-default-alpn`.
pub const SVC_KEY_NO_DEFAULT_ALPN: u16 = 2;
/// `port`.
pub const SVC_KEY_PORT: u16 = 3;
/// `ipv4hint`.
pub const SVC_KEY_IPV4HINT: u16 = 4;
/// `ech`.
pub const SVC_KEY_ECH: u16 = 5;
/// `ipv6hint`.
pub const SVC_KEY_IPV6HINT: u16 = 6;

const KEY_MNEMONICS: [(&str, u16); 7] = [
    ("mandatory", SVC_KEY_MANDATORY),
    ("alpn", SVC_KEY_ALPN),
    ("no-default-alpn", SVC_KEY_NO_DEFAULT_ALPN),
    ("port", SVC_KEY_PORT),
    ("ipv4hint", SVC_KEY_IPV4HINT),
    ("ech", SVC_KEY_ECH),
    ("ipv6hint", SVC_KEY_IPV6HINT),
];

/// One SvcParamKey and the wire octets of its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvcParam {
    /// The SvcParamKey.
    pub key: u16,
    /// The SvcParamValue in wire form.
    pub value: Vec<u8>,
}

/// The RDATA of an SVCB or HTTPS record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Svcb {
    /// SvcPriority.
    pub priority: u16,
    /// TargetName, as written.
    pub target: String,
    /// SvcParams in ascending key order.
    pub params: Vec<SvcParam>,
}

impl Svcb {
    /// Parses the presentation form `priority target key[=value] …`. The
    /// params are sorted by key (§2.2). Malformed text is a
    /// presentation-form error.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let tokens = split_fields(value).unwrap_or_default();
        let [priority, target, params @ ..] = tokens.as_slice() else {
            return Err(presentation(format!("SVCB/HTTPS: {value:?}")));
        };
        let priority = parse_decimal(priority, U16_MAX)
            .ok_or_else(|| presentation(format!("SVCB priority {priority:?}")))?;
        let params = parse_params(params).map_err(|e| presentation(format!("SVCB params: {e}")))?;
        Ok(Self {
            priority: priority as u16,
            target: (*target).to_owned(),
            params,
        })
    }

    /// Decodes SVCB / HTTPS wire octets (§2.2). Param values are kept as
    /// octets.
    pub fn from_rdata(data: &[u8]) -> Result<Self, Error> {
        if data.len() < SVCB_MIN_LENGTH {
            return Err(rdata(format!("SVCB rdata length {}", data.len())));
        }
        let (target, mut pos) =
            parse_domain_name(data, 2).map_err(|e| rdata(format!("SVCB target: {e}")))?;
        let mut params = Vec::new();
        while pos < data.len() {
            if pos + PARAM_HEADER_LENGTH > data.len() {
                return Err(rdata("SVCB param header truncated"));
            }
            let key = be16(data, pos);
            let n = usize::from(be16(data, pos + 2));
            pos += PARAM_HEADER_LENGTH;
            let value = data
                .get(pos..pos + n)
                .ok_or_else(|| rdata(format!("SVCB param {key} value truncated")))?;
            params.push(SvcParam {
                key,
                value: value.to_vec(),
            });
            pos += n;
        }
        Ok(Self {
            priority: be16(data, 0),
            target,
            params,
        })
    }
}

impl RecordHandler for Svcb {
    /// The target keeps its case: SVCB / HTTPS are not on the RFC 4034
    /// §6.2 list, so their canonical form does not lowercase it (RFC 6840
    /// §5.1).
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        let target = domain_name_to_wire_preserve_case(&self.target)
            .map_err(|e| rdata(format!("SVCB target {:?}: {e}", self.target)))?;
        let params_len: usize = self
            .params
            .iter()
            .map(|p| PARAM_HEADER_LENGTH + p.value.len())
            .sum();
        b.append_u16(len16(2 + target.len() + params_len));
        b.append_u16(self.priority);
        b.append_bytes(&target);
        for p in &self.params {
            b.append_u16(p.key);
            b.append_u16(len16(p.value.len()));
            b.append_bytes(&p.value);
        }
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The factory for SVCB and HTTPS.
pub(super) fn factory(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    Svcb::parse(value)
        .ok()
        .map(|h| Box::new(h) as Box<dyn RecordHandler>)
}

/// A registered mnemonic (`alpn`) or the numeric form `keyNNNNN` (§2.1),
/// either case.
fn parse_key(s: &str) -> Result<u16, String> {
    let lower = s.to_ascii_lowercase();
    if let Some((_, k)) = KEY_MNEMONICS.iter().find(|(m, _)| *m == lower) {
        return Ok(*k);
    }
    match lower.strip_prefix(NUMERIC_KEY_PREFIX) {
        Some(digits) if !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit()) => {
            parse_decimal(digits, U16_MAX)
                .map(|k| k as u16)
                .ok_or_else(|| format!("SvcParamKey {s:?}: out of range"))
        }
        _ => Err(format!("unknown SvcParamKey {s:?}")),
    }
}

/// `key[=value]` tokens to params sorted by key (§2.2).
fn parse_params(tokens: &[&str]) -> Result<Vec<SvcParam>, String> {
    let mut params = tokens
        .iter()
        .map(|tok| {
            let (key, text) = tok.split_once('=').unwrap_or((tok, ""));
            let key = parse_key(key)?;
            Ok(SvcParam {
                key,
                value: encode_value(key, parse_value(text)?)?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    params.sort_by_key(|p| p.key);
    Ok(params)
}

/// Splits `value` at the white space that is neither in double quotes nor
/// escaped. `None` when a quote is not closed.
fn split_fields(value: &str) -> Option<Vec<&str>> {
    let mut fields = Vec::new();
    let mut start = None;
    let (mut in_quote, mut escaped) = (false, false);
    // Only ASCII octets end a field, so the slices are at char boundaries.
    for (i, c) in value.bytes().enumerate() {
        if escaped {
            escaped = false;
        } else if !in_quote && is_txt_space(c) {
            fields.extend(start.take().map(|s| &value[s..i]));
        } else {
            start = start.or(Some(i));
            escaped = c == b'\\';
            in_quote ^= c == b'"';
        }
    }
    fields.extend(start.map(|s| &value[s..]));
    (!in_quote).then_some(fields)
}

/// The octets of the text after `key=`, one character-string (§2.1),
/// quoted or bare and with the escapes of TXT.
fn parse_value(text: &str) -> Result<Vec<u8>, String> {
    let mut strings = parse_txt_value(text).map_err(|e| e.to_string())?;
    if strings.len() > 1 {
        return Err(format!("{text:?} is not one character-string"));
    }
    Ok(strings.pop().unwrap_or_default())
}

/// An SvcParamValue, with its escapes read, in wire form by the key's
/// format.
fn encode_value(key: u16, octets: Vec<u8>) -> Result<Vec<u8>, String> {
    let text = String::from_utf8_lossy(&octets);
    let value = text.as_ref();
    match key {
        SVC_KEY_MANDATORY => encode_mandatory(value),
        SVC_KEY_ALPN => encode_alpn(&octets),
        SVC_KEY_NO_DEFAULT_ALPN => Ok(Vec::new()),
        SVC_KEY_PORT => parse_decimal(value.trim(), U16_MAX)
            .map(|p| (p as u16).to_be_bytes().to_vec())
            .ok_or_else(|| format!("port {value:?}: invalid")),
        SVC_KEY_IPV4HINT => encode_hints(value, "ipv4hint", |p| {
            p.parse::<Ipv4Addr>().ok().map(|ip| ip.octets())
        }),
        // §7.3: the ECH value is base64 in presentation form.
        SVC_KEY_ECH => base64_std_decode(value).ok_or_else(|| format!("ech {value:?}: invalid")),
        // An IPv4-mapped address belongs in ipv4hint.
        SVC_KEY_IPV6HINT => encode_hints(value, "ipv6hint", |p| {
            p.parse::<Ipv6Addr>()
                .ok()
                .filter(|ip| ip.to_ipv4_mapped().is_none())
                .map(|ip| ip.octets())
        }),
        // §2.1: the octets of the character-string of a key written as
        // keyNNNNN are its wire format.
        _ => Ok(octets),
    }
}

/// A comma-separated key list in ascending order (§7.3).
fn encode_mandatory(value: &str) -> Result<Vec<u8>, String> {
    let mut keys = value
        .split(',')
        .map(|p| parse_key(p.trim()).map_err(|e| format!("mandatory: {e}")))
        .collect::<Result<Vec<u16>, String>>()?;
    keys.sort_unstable();
    Ok(keys.iter().flat_map(|k| k.to_be_bytes()).collect())
}

/// Comma-separated ALPN ids, with a comma or a backslash in one written
/// `\,` or `\\` (Appendix A.1), each after a length octet (§7.1.1).
fn encode_alpn(value: &[u8]) -> Result<Vec<u8>, String> {
    let shown = || String::from_utf8_lossy(value).into_owned();
    let mut ids = vec![Vec::new()];
    let mut octets = value.iter().copied();
    while let Some(c) = octets.next() {
        let octet = match c {
            b',' => {
                ids.push(Vec::new());
                continue;
            }
            b'\\' => octets
                .next()
                .filter(|e| matches!(e, b',' | b'\\'))
                .ok_or_else(|| {
                    format!(
                        "alpn {:?}: a backslash before neither a comma nor a backslash",
                        shown()
                    )
                })?,
            _ => c,
        };
        if let Some(id) = ids.last_mut() {
            id.push(octet);
        }
    }
    let mut out = Vec::with_capacity(value.len() + 1);
    for id in ids {
        let length = u8::try_from(id.len())
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("alpn {:?}: an id has {} octets", shown(), id.len()))?;
        out.push(length);
        out.extend(id);
    }
    Ok(out)
}

/// Comma-separated addresses, concatenated (§7.4).
fn encode_hints<const N: usize>(
    value: &str,
    what: &str,
    octets: impl Fn(&str) -> Option<[u8; N]>,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for p in value.split(',') {
        out.extend(octets(p.trim()).ok_or_else(|| format!("{what} {p:?}: invalid"))?);
    }
    Ok(out)
}
