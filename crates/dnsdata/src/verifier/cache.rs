//! The cache of resolver responses.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use crate::zone::ResourceRecord;

/// Caches resolver responses keyed by (name, type).
///
/// The verifier consults the cache before every resolver query and puts
/// each successful response back. Resolver errors are never cached.
///
/// An implementation may use any eviction or TTL policy; the verifier
/// does not look at TTLs. It should give back the records it was given:
/// a record received off the wire keeps its RDATA octets
/// ([`ResourceRecord::with_rdata`]), and a cache that rebuilds records
/// from their presentation form loses them, so TLSA, SMIMEA, SVCB and
/// HTTPS answers then need the zone handlers.
///
/// A response with no records (NODATA) is a valid entry: `get` must
/// return `Some(vec![])` for it.
pub trait Cache {
    /// The records cached for (`name`, `qtype`), or `None` on a miss.
    fn get(&self, name: &str, qtype: u16) -> Option<Vec<ResourceRecord>>;

    /// Stores `records` for (`name`, `qtype`).
    fn put(&self, name: &str, qtype: u16, records: Vec<ResourceRecord>);
}

/// An unbounded in-memory [`Cache`] for short-lived batch runs; entries
/// never expire. Safe to share between threads.
#[derive(Debug, Default)]
pub struct MemoryCache {
    entries: Mutex<HashMap<(String, u16), Vec<ResourceRecord>>>,
}

impl MemoryCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of cached (name, type) pairs.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// The map, also after a panic in another thread poisoned the lock
    /// (each operation leaves the map consistent).
    fn lock(&self) -> MutexGuard<'_, HashMap<(String, u16), Vec<ResourceRecord>>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Cache for MemoryCache {
    fn get(&self, name: &str, qtype: u16) -> Option<Vec<ResourceRecord>> {
        self.lock().get(&(name.to_string(), qtype)).cloned()
    }

    fn put(&self, name: &str, qtype: u16, records: Vec<ResourceRecord>) {
        self.lock().insert((name.to_string(), qtype), records);
    }
}
