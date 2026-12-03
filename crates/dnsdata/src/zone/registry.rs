//! The RR handler registry: which type-specific handler parses a
//! record's RDATA.

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use super::{Error, ResourceRecord, svcb, tlsa};
use crate::types;
use crate::wire::Builder;

/// The handler for the RDATA of one RR type: it knows how to write the
/// RDATA in wire form.
pub trait RecordHandler: fmt::Debug + Send + Sync {
    /// Appends `rdlength (u16) + rdata` to `b`.
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error>;

    /// The handler as [`Any`], so a caller can downcast it to the
    /// concrete type (`h.as_any().downcast_ref::<Tlsa>()`).
    fn as_any(&self) -> &dyn Any;
}

/// Builds the handler for a record from its presentation-form value;
/// `None` when the value does not parse (the record then keeps its value
/// as text, as in dnsdata-go).
pub type HandlerFactory =
    Arc<dyn Fn(&ResourceRecord, &str) -> Option<Box<dyn RecordHandler>> + Send + Sync>;

/// Maps RR types to the [`HandlerFactory`] that builds their
/// [`RecordHandler`].
///
/// dnsdata-go keeps a process-wide default registry; this crate has no
/// global state, so the caller owns the registry and passes it to
/// [`ResourceRecord::handler`] and [`ResourceRecord::wire_body`]. An
/// empty registry (`Registry::default()`) leaves only the built-in
/// encoders.
#[derive(Clone, Default)]
pub struct Registry {
    factories: HashMap<u16, HandlerFactory>,
}

impl Registry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// A registry holding the bundled zone handlers (see
    /// [`Registry::register_zone_handlers`]).
    pub fn with_zone_handlers() -> Self {
        let mut reg = Self::new();
        reg.register_zone_handlers();
        reg
    }

    /// Installs `factory` for `rr_type`, replacing any earlier one.
    pub fn register<F>(&mut self, rr_type: u16, factory: F)
    where
        F: Fn(&ResourceRecord, &str) -> Option<Box<dyn RecordHandler>> + Send + Sync + 'static,
    {
        self.factories.insert(rr_type, Arc::new(factory));
    }

    /// Removes the factory for `rr_type`, if any.
    pub fn unregister(&mut self, rr_type: u16) {
        self.factories.remove(&rr_type);
    }

    /// The factory registered for `rr_type`.
    pub fn lookup(&self, rr_type: u16) -> Option<&HandlerFactory> {
        self.factories.get(&rr_type)
    }

    /// Installs the bundled zone handlers: TLSA and SMIMEA (one parser,
    /// RFC 8162 shares the TLSA format), SVCB and HTTPS (RFC 9460 §9.1).
    /// The DNSSEC types are installed by the `dnssec` module.
    pub fn register_zone_handlers(&mut self) {
        self.register(types::TYPE_TLSA, tlsa::factory);
        self.register(types::TYPE_SMIMEA, tlsa::factory);
        self.register(types::TYPE_SVCB, svcb::factory);
        self.register(types::TYPE_HTTPS, svcb::factory);
    }
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut types: Vec<u16> = self.factories.keys().copied().collect();
        types.sort_unstable();
        f.debug_struct("Registry").field("types", &types).finish()
    }
}
