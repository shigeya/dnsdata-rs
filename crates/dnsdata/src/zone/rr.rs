//! A resource record in presentation form, and its wire encoding.

use std::fmt;

use super::error::{presentation, rdata};
use super::registry::{RecordHandler, Registry};
use super::text::parse_decimal;
use super::{Error, builtin, svcb, tlsa};
use crate::codec::hex_decode;
use crate::types::{self, rr_class_name, rr_type_name};
use crate::wire::{Builder, domain_name_to_wire, format_generic_rdata, rdata_to_string};

/// The RFC 3597 §5 generic RDATA marker.
pub(super) const GENERIC_RDATA_MARKER: &str = "\\#";
/// The largest RDLENGTH a u16 can carry.
const MAX_RDATA_LENGTH: usize = 0xffff;

/// The factory type as `handler_from_generic` takes it.
type FactoryFn = dyn Fn(&ResourceRecord, &str) -> Option<Box<dyn RecordHandler>> + Send + Sync;

/// A single DNS resource record in presentation form. The value (the
/// RDATA in presentation form) is kept verbatim; a type-specific handler
/// parses it on demand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord {
    /// The owner name.
    pub label: String,
    /// The TTL.
    pub ttl: u32,
    /// The class code.
    pub class: u16,
    /// The type code.
    pub rr_type: u16,
    /// The RDATA in presentation form.
    pub value: String,
    /// The RDATA as received, see [`ResourceRecord::with_rdata`].
    received: Option<Vec<u8>>,
}

impl ResourceRecord {
    /// A record from its fields, class and type given as codes.
    pub fn new(
        label: impl Into<String>,
        ttl: u32,
        class: u16,
        rr_type: u16,
        value: impl Into<String>,
    ) -> Self {
        Self {
            label: label.into(),
            ttl,
            class,
            rr_type,
            value: value.into(),
            received: None,
        }
    }

    /// A record from its fields, class and type given as mnemonics
    /// (`"IN"`, `"A"`, `"CLASS65280"`, `"TYPE65400"`, …). An unknown
    /// mnemonic is [`Error::Mnemonic`].
    pub fn from_mnemonics(
        label: impl Into<String>,
        ttl: u32,
        class: &str,
        rr_type: &str,
        value: impl Into<String>,
    ) -> Result<Self, Error> {
        let class = types::string_to_rr_class(class).map_err(Error::Mnemonic)?;
        let rr_type = types::string_to_rr_type(rr_type).map_err(Error::Mnemonic)?;
        Ok(Self::new(label, ttl, class, rr_type, value))
    }

    /// A record read off the wire: `value` is its presentation form and
    /// `rdata` the RDATA octets it was decoded from. [`Self::wire_body`]
    /// writes `rdata` when neither a handler nor a built-in encoder knows
    /// the type, so a received record still encodes (and its RRSIG
    /// verifies) without the handlers registered.
    pub fn with_rdata(
        label: impl Into<String>,
        ttl: u32,
        class: u16,
        rr_type: u16,
        value: impl Into<String>,
        rdata: &[u8],
    ) -> Result<Self, Error> {
        check_rdata_length(rdata)?;
        Ok(Self {
            received: Some(rdata.to_vec()),
            ..Self::new(label, ttl, class, rr_type, value)
        })
    }

    /// A record whose value is the RFC 3597 generic form of `rdata`. Its
    /// wire form is `rdata` verbatim for any type, which keeps the
    /// canonical form of received data intact.
    pub fn from_rdata(
        label: impl Into<String>,
        ttl: u32,
        class: u16,
        rr_type: u16,
        rdata: &[u8],
    ) -> Result<Self, Error> {
        check_rdata_length(rdata)?;
        Ok(Self::new(
            label,
            ttl,
            class,
            rr_type,
            format_generic_rdata(rdata),
        ))
    }

    /// The RDATA octets the record was built with by
    /// [`Self::with_rdata`].
    pub fn received_rdata(&self) -> Option<&[u8]> {
        self.received.as_deref()
    }

    /// The RDATA octets when the value is in the RFC 3597 generic form,
    /// `None` for any other value.
    pub fn generic_rdata(&self) -> Result<Option<Vec<u8>>, Error> {
        parse_generic_rdata(&self.value)
    }

    /// The type-specific handler built by `reg`'s factory for this
    /// record's type, or `None` when there is no factory or the value
    /// does not parse. A value in generic form is decoded from its
    /// octets by type, so a known type received as generic RDATA still
    /// yields its handler.
    ///
    /// dnsdata-go caches the handler on the record; here it is built on
    /// each call.
    pub fn handler(&self, reg: &Registry) -> Option<Box<dyn RecordHandler>> {
        let factory = reg.lookup(self.rr_type)?;
        match self.generic_rdata() {
            Err(_) => None,
            Ok(Some(raw)) => self.handler_from_generic(factory.as_ref(), &raw),
            Ok(None) => factory(self, &self.value),
        }
    }

    /// The handler for a record held in generic form, decoding the octets
    /// by type. `None` when they do not decode.
    fn handler_from_generic(
        &self,
        factory: &FactoryFn,
        raw: &[u8],
    ) -> Option<Box<dyn RecordHandler>> {
        match self.rr_type {
            types::TYPE_TLSA | types::TYPE_SMIMEA => factory(self, &tlsa::format_rdata(raw)),
            types::TYPE_SVCB | types::TYPE_HTTPS => svcb::Svcb::from_rdata(raw)
                .ok()
                .map(|h| Box::new(h) as Box<dyn RecordHandler>),
            t => {
                let pres = rdata_to_string(raw, t, raw, 0).ok()?;
                if pres.starts_with(GENERIC_RDATA_MARKER) {
                    return None;
                }
                factory(self, &pres)
            }
        }
    }

    /// Appends `owner name (wire) + type (u16) + class (u16)` to `b`.
    pub fn wire_header(&self, b: &mut Builder) -> Result<(), Error> {
        let name = domain_name_to_wire(&self.label).map_err(Error::Name)?;
        b.append_bytes(&name);
        b.append_u16(self.rr_type);
        b.append_u16(self.class);
        Ok(())
    }

    /// Appends `rdlength (u16) + rdata` to `b`.
    ///
    /// A value in generic form is written verbatim for any type, ahead of
    /// any handler. Otherwise the handler from `reg` writes the RDATA if
    /// there is one, else the built-in encoder for A, NS, CNAME, SOA,
    /// PTR, DNAME, MX, TXT, AAAA, SRV and CAA. For any other type a
    /// record built by [`Self::with_rdata`] writes the octets it was
    /// received as. Any other record fails with an RDATA format error
    /// when `reg` has a factory for the type (the factory rejected the
    /// value), and writes nothing when it has none.
    ///
    /// The encoders write the names of the types in RFC 4034 §6.2 in
    /// lowercase, but octets written as they are can hold such a name in
    /// the letter case received (RP, NAPTR, AFSDB, …). The canonical form,
    /// which an RRSIG covers, is made where a signature is made or checked
    /// ([`crate::dnssec::Zone::create_digest_target`]).
    pub fn wire_body(&self, reg: &Registry, b: &mut Builder) -> Result<(), Error> {
        if let Some(raw) = self.generic_rdata()? {
            write_generic(b, &raw);
            return Ok(());
        }
        if let Some(h) = self.handler(reg) {
            return h.wire_body(b);
        }
        if reg.lookup(self.rr_type).is_some() && self.received.is_none() {
            // The registry knows the type but its factory rejected the
            // value (a DNSKEY without key data, a DS without digest, …):
            // writing nothing would make an empty RDATA out of it.
            return Err(rdata(format!(
                "{} value does not parse: {:?}",
                rr_type_name(self.rr_type),
                self.value
            )));
        }
        let v = self.value.as_str();
        match self.rr_type {
            types::TYPE_A => builtin::write_a(b, v),
            types::TYPE_NS | types::TYPE_CNAME | types::TYPE_PTR | types::TYPE_DNAME => {
                builtin::write_single_name(b, v)
            }
            types::TYPE_SOA => builtin::write_soa(b, v),
            types::TYPE_MX => builtin::write_mx(b, v),
            types::TYPE_TXT => builtin::write_txt(b, v),
            types::TYPE_AAAA => builtin::write_aaaa(b, v),
            types::TYPE_SRV => builtin::write_srv(b, v),
            types::TYPE_CAA => builtin::write_caa(b, v),
            _ => {
                if let Some(raw) = &self.received {
                    write_generic(b, raw);
                }
                Ok(())
            }
        }
    }

    /// The character-strings of a TXT record, whether its value is in
    /// presentation form or in generic form.
    pub fn txt_strings(&self) -> Result<Vec<Vec<u8>>, Error> {
        if self.rr_type != types::TYPE_TXT {
            return Err(rdata(format!(
                "TXTStrings on type {}",
                rr_type_name(self.rr_type)
            )));
        }
        match self.generic_rdata()? {
            Some(raw) => builtin::split_character_strings(&raw),
            None => builtin::parse_txt_value(&self.value),
        }
    }
}

/// `label ttl class type value`.
impl fmt::Display for ResourceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {} {}",
            self.label,
            self.ttl,
            rr_class_name(self.class),
            rr_type_name(self.rr_type),
            self.value
        )
    }
}

fn check_rdata_length(data: &[u8]) -> Result<(), Error> {
    if data.len() > MAX_RDATA_LENGTH {
        return Err(rdata(format!("RDATA length {}", data.len())));
    }
    Ok(())
}

/// Appends `rdlength + rdata`.
fn write_generic(b: &mut Builder, raw: &[u8]) {
    b.append_u16(builtin::len16(raw.len()));
    b.append_bytes(raw);
}

/// Parses the RFC 3597 §5 generic RDATA form `\# <length> <hex>` (the
/// hex may be split by whitespace). `Ok(None)` when `value` is not in
/// that form; a declared length that does not match the hex, or
/// malformed hex, is a presentation-form error.
pub fn parse_generic_rdata(value: &str) -> Result<Option<Vec<u8>>, Error> {
    let fields: Vec<&str> = value.split_whitespace().collect();
    if fields.first() != Some(&GENERIC_RDATA_MARKER) {
        return Ok(None);
    }
    let declared = fields
        .get(1)
        .ok_or_else(|| presentation(format!("generic RDATA: missing length in {value:?}")))?;
    let length = parse_decimal(declared, MAX_RDATA_LENGTH as u64)
        .ok_or_else(|| presentation(format!("generic RDATA: length {declared:?}")))?;
    let raw = hex_decode(&fields[2..].concat())
        .ok_or_else(|| presentation("generic RDATA hex: invalid hex"))?;
    if raw.len() as u64 != length {
        return Err(presentation(format!(
            "generic RDATA: length {length}, hex has {} octets",
            raw.len()
        )));
    }
    Ok(Some(raw))
}
