//! The DNSSEC record handlers in a [`Registry`].

use super::{Dnskey, Ds, Nsec, Nsec3, Nsec3Param, Rrsig};
use crate::types;
use crate::zone::{RecordHandler, Registry, ResourceRecord};

impl Registry {
    /// A registry holding the DNSSEC handlers (see
    /// [`Registry::register_dnssec_handlers`]).
    pub fn with_dnssec_handlers() -> Self {
        let mut reg = Self::new();
        reg.register_dnssec_handlers();
        reg
    }

    /// Installs the DNSSEC handlers: DNSKEY and CDNSKEY (RFC 7344 §3.2),
    /// RRSIG, DS and CDS (RFC 7344 §3.1), NSEC, NSEC3 and NSEC3PARAM. A
    /// value that does not parse yields no handler, and the record keeps
    /// its value as text. Calling it again replaces the same entries.
    pub fn register_dnssec_handlers(&mut self) {
        self.register(types::TYPE_DNSKEY, dnskey_factory);
        self.register(types::TYPE_CDNSKEY, dnskey_factory);
        self.register(types::TYPE_RRSIG, |_, v| boxed(Rrsig::parse(v)));
        self.register(types::TYPE_DS, |_, v| boxed(Ds::parse(v)));
        self.register(types::TYPE_CDS, |_, v| boxed(Ds::parse(v)));
        self.register(types::TYPE_NSEC, |_, v| boxed(Nsec::parse(v)));
        self.register(types::TYPE_NSEC3, |_, v| boxed(Nsec3::parse(v)));
        self.register(types::TYPE_NSEC3PARAM, |_, v| boxed(Nsec3Param::parse(v)));
    }
}

/// The DNSKEY handler keeps the record's owner name (the DS digest
/// input).
fn dnskey_factory(rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    boxed(Dnskey::parse(rr.label.clone(), value))
}

fn boxed<H: RecordHandler + 'static, E>(parsed: Result<H, E>) -> Option<Box<dyn RecordHandler>> {
    parsed.ok().map(|h| Box::new(h) as Box<dyn RecordHandler>)
}
