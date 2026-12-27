//! Signed-zone fixtures for the verifier tests: dnsdata-go's
//! `chain_test.go` helpers (`newSignedZone`, `addSignedRR`,
//! `addAndSignDS`, `rrsetWithSigs`, `makeTrustAnchor`, `mockResolver`).
//!
//! dnsdata-go signs with fresh random keys; here each zone's ECDSA P-256
//! key comes from a fixed scalar and RFC 6979 nonces, so the fixtures
//! need no random source and are the same on every run.

use std::collections::HashMap;
use std::future::{Future, ready};
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use dnsdata::dnssec::{AnchorDs, Dnskey, RootAnchors, Rrsig, Zone, label_count};
use dnsdata::resolver::{Error, Response};
use dnsdata::types::{CLASS_IN, TYPE_A, TYPE_DNSKEY, TYPE_DS, TYPE_RRSIG};
use dnsdata::verifier::{QueryFuture, Resolver, ValidationResult, Verifier, VerifierBuilder};
use dnsdata::zone::ResourceRecord;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

/// The verifier's clock in these tests: 2026-06-01T00:00:00Z.
pub const NOW: i64 = 1_780_272_000;
/// One hour before [`NOW`].
pub const INCEPTION: i64 = NOW - 3600;
/// A day after [`NOW`].
pub const EXPIRE: i64 = NOW + 86_400;

const ALG_ECDSAP256SHA256: u8 = 13;
const DIGEST_SHA256: u8 = 2;
const KEY_TTL: u32 = 3600;

/// Runs a future that never waits (every resolver here answers at once).
pub fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// A zone with one P-256 CSK that signs every RRset added to it.
pub struct SignedZone {
    pub name: String,
    pub zone: Zone,
    pub key: Dnskey,
    signing: SigningKey,
}

impl SignedZone {
    /// A zone at `name` whose key (flags 257) comes from `seed`, with its
    /// self-signed DNSKEY RRset.
    pub fn new(name: &str, seed: u8) -> Self {
        Self::with_flags(name, seed, 257)
    }

    /// As [`SignedZone::new`] with the key's DNSKEY flags.
    pub fn with_flags(name: &str, seed: u8, flags: u16) -> Self {
        Self::with_key_form(name, seed, (flags, 3))
    }

    /// As [`SignedZone::new`] with the key's DNSKEY (flags, protocol).
    pub fn with_key_form(name: &str, seed: u8, (flags, protocol): (u16, u8)) -> Self {
        let signing = SigningKey::from_slice(&[seed; 32]).expect("scalar");
        let point = signing.verifying_key().to_sec1_point(false);
        let value = format!(
            "{flags} {protocol} {ALG_ECDSAP256SHA256} {}",
            base64(&point.as_bytes()[1..])
        );
        let key = Dnskey::parse(name, &value).expect("DNSKEY");
        let mut z = Self {
            name: name.to_string(),
            zone: Zone::new(),
            key,
            signing,
        };
        z.add_signed(name, KEY_TTL, TYPE_DNSKEY, &value);
        z
    }

    /// Adds a record and signs its RRset (again) for [`INCEPTION`] to
    /// [`EXPIRE`].
    pub fn add_signed(&mut self, owner: &str, ttl: u32, rr_type: u16, value: &str) {
        self.add_signed_window(owner, ttl, rr_type, value, INCEPTION, EXPIRE);
    }

    /// Adds a record and signs its RRset for the given window.
    pub fn add_signed_window(
        &mut self,
        owner: &str,
        ttl: u32,
        rr_type: u16,
        value: &str,
        inception: i64,
        expire: i64,
    ) {
        self.zone
            .add_rr(ResourceRecord::new(owner, ttl, CLASS_IN, rr_type, value));
        self.sign(owner, ttl, rr_type, inception, expire);
    }

    /// Signs the RRset (`owner`, `rr_type`) as it stands and adds the
    /// RRSIG. A wildcard owner's `*` label is not counted.
    pub fn sign(&mut self, owner: &str, ttl: u32, rr_type: u16, inception: i64, expire: i64) {
        let rrsig = self.rrsig_over(owner, ttl, rr_type, inception, expire);
        self.zone.add_rr(ResourceRecord::new(
            owner,
            ttl,
            CLASS_IN,
            TYPE_RRSIG,
            rrsig.value_string(),
        ));
    }

    /// The RRSIG this zone's key makes over (`owner`, `rr_type`).
    pub fn rrsig_over(
        &self,
        owner: &str,
        ttl: u32,
        rr_type: u16,
        inception: i64,
        expire: i64,
    ) -> Rrsig {
        let wildcard = usize::from(owner.starts_with("*."));
        let labels = u8::try_from(label_count(owner) - wildcard).expect("labels");
        self.rrsig_with_labels(owner, ttl, rr_type, labels, (inception, expire))
    }

    /// As [`SignedZone::rrsig_over`] with the RRSIG's label count given:
    /// fewer labels than `owner` has make the digest over the wildcard
    /// owner (RFC 4034 §3.1.3), as a server that expanded a wildcard
    /// signs it. `window` is (inception, expiration).
    pub fn rrsig_with_labels(
        &self,
        owner: &str,
        ttl: u32,
        rr_type: u16,
        labels: u8,
        window: (i64, i64),
    ) -> Rrsig {
        let (inception, expire) = window;
        let mut rrsig = Rrsig {
            type_covered: rr_type,
            algorithm: ALG_ECDSAP256SHA256,
            labels,
            original_ttl: ttl,
            expire,
            inception,
            key_tag: self.key.key_tag,
            signer: self.name.clone(),
            signature: Vec::new(),
        };
        let data = self
            .zone
            .create_digest_target(&rrsig, owner, rr_type)
            .expect("digest target")
            .expect("RRset present");
        let sig: Signature = self.signing.sign(&data);
        rrsig.signature = sig.to_bytes().to_vec();
        rrsig
    }

    /// dnsdata-go `addWildcardSynthesisedRR`: adds a record at `synth`
    /// and an RRSIG over it with `labels` labels, the closest encloser's
    /// count (2 for `*.example.com.`), so the answer reads as expanded
    /// from the wildcard.
    pub fn add_wildcard_synthesised(
        &mut self,
        synth: &str,
        ttl: u32,
        rr_type: u16,
        value: &str,
        labels: u8,
    ) {
        self.zone
            .add_rr(ResourceRecord::new(synth, ttl, CLASS_IN, rr_type, value));
        let rrsig = self.rrsig_with_labels(synth, ttl, rr_type, labels, (INCEPTION, EXPIRE));
        self.zone.add_rr(ResourceRecord::new(
            synth,
            ttl,
            CLASS_IN,
            TYPE_RRSIG,
            rrsig.value_string(),
        ));
    }

    /// dnsdata-go `injectKey`: adds an attacker's DNSKEY (from `seed`,
    /// with `flags`) to this zone's DNSKEY RRset, signs the enlarged
    /// RRset with it, and signs an A at `evil.<zone>` with it alone.
    /// Returns the attacker's key.
    pub fn inject_key(&mut self, seed: u8, flags: u16) -> Dnskey {
        let name = self.name.clone();
        let mut attacker = Self::with_flags(&name, seed, flags);
        let key_value = attacker.zone.find_rr_set(&name, TYPE_DNSKEY)[0]
            .value
            .clone();
        // The attacker signs over this zone's records.
        std::mem::swap(&mut self.zone, &mut attacker.zone);
        attacker.add_signed(&name, KEY_TTL, TYPE_DNSKEY, &key_value);
        let evil = if name == "." {
            "evil.".to_string()
        } else {
            format!("evil.{name}")
        };
        attacker.add_signed(&evil, 300, TYPE_A, "203.0.113.66");
        std::mem::swap(&mut self.zone, &mut attacker.zone);
        attacker.key
    }

    /// Adds and signs a SHA-256 DS for `child_key` at `child`.
    pub fn add_ds(&mut self, child: &str, child_key: &Dnskey) {
        let value = ds_value(child_key);
        self.add_signed(child, KEY_TTL, TYPE_DS, &value);
    }

    /// The records of (`name`, `rr_type`) and the RRSIGs at `name` that
    /// cover it, as a resolver returns them.
    pub fn rrset_with_sigs(&self, name: &str, rr_type: u16) -> Vec<ResourceRecord> {
        let mut out = self.zone.find_rr_set(name, rr_type).to_vec();
        out.extend(
            self.zone
                .find_rr_set(name, TYPE_RRSIG)
                .iter()
                .filter(|rr| Rrsig::parse(&rr.value).is_ok_and(|s| s.type_covered == rr_type))
                .cloned(),
        );
        out
    }
}

/// The presentation value of a SHA-256 DS for `key`.
pub fn ds_value(key: &Dnskey) -> String {
    let digest = Sha256::digest(key.ds_digest_data().expect("DS digest data"));
    format!(
        "{} {} {DIGEST_SHA256} {}",
        key.key_tag,
        key.algorithm,
        hex_upper(&digest)
    )
}

/// Trust anchors holding one SHA-256 DS of `root_key`.
pub fn trust_anchor(root_key: &Dnskey) -> RootAnchors {
    let digest = Sha256::digest(root_key.ds_digest_data().expect("DS digest data"));
    RootAnchors {
        last_updated: "test".to_string(),
        source: "test-fixture".to_string(),
        ds: Some(vec![AnchorDs {
            key_tag: root_key.key_tag,
            algorithm: root_key.algorithm,
            digest_type: DIGEST_SHA256,
            digest: hex_upper(&digest),
        }]),
        dnskeys: None,
    }
}

/// A resolver answering from a fixed (name, type) map; names compare in
/// lower case. Clones share the map, so a test can change it after the
/// verifier is built. `queries` records every query.
type RecordMap = HashMap<(String, u16), Vec<ResourceRecord>>;

#[derive(Clone, Default)]
pub struct MockResolver {
    responses: Arc<Mutex<RecordMap>>,
    rcodes: Arc<Mutex<HashMap<(String, u16), u8>>>,
    err_once: Arc<Mutex<HashMap<String, Error>>>,
    pub queries: Arc<Mutex<Vec<(String, u16)>>>,
}

impl MockResolver {
    /// Sets the answer to (`name`, `rr_type`).
    pub fn set(&self, name: &str, rr_type: u16, records: Vec<ResourceRecord>) {
        self.responses
            .lock()
            .unwrap()
            .insert((name.to_lowercase(), rr_type), records);
    }

    /// The answer to (`name`, `rr_type`).
    pub fn get(&self, name: &str, rr_type: u16) -> Vec<ResourceRecord> {
        self.responses
            .lock()
            .unwrap()
            .get(&(name.to_lowercase(), rr_type))
            .cloned()
            .unwrap_or_default()
    }

    /// Answers (`name`, `rr_type`) with `rcode` and no records.
    pub fn set_rcode(&self, name: &str, rr_type: u16, rcode: u8) {
        self.rcodes
            .lock()
            .unwrap()
            .insert((name.to_lowercase(), rr_type), rcode);
    }

    /// Fails the next query for `name` with `err`.
    pub fn fail_once(&self, name: &str, err: Error) {
        self.err_once.lock().unwrap().insert(name.to_string(), err);
    }

    /// How many queries were made.
    pub fn query_count(&self) -> usize {
        self.queries.lock().unwrap().len()
    }

    fn answer(&self, name: &str, qtype: u16) -> Result<Response, Error> {
        self.queries.lock().unwrap().push((name.to_string(), qtype));
        if let Some(e) = self.err_once.lock().unwrap().remove(name) {
            return Err(e);
        }
        let key = (name.to_lowercase(), qtype);
        if let Some(rcode) = self.rcodes.lock().unwrap().get(&key) {
            return Ok(Response {
                rcode: *rcode,
                ..Response::default()
            });
        }
        Ok(Response {
            records: self.get(name, qtype),
            ..Response::default()
        })
    }
}

impl Resolver for MockResolver {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        Box::pin(ready(self.answer(name, qtype)))
    }
}

/// A builder with `resolver`, `anchors` and the clock at [`NOW`].
pub fn builder(resolver: &MockResolver, anchors: RootAnchors) -> VerifierBuilder {
    Verifier::builder()
        .resolver(resolver.clone())
        .trust_anchors(anchors)
        .clock(|| NOW)
}

/// The three-level chain of dnsdata-go `buildChain`: the root, `com.`
/// and `example.com.`, with signed delegations and two signed A records
/// (`www.example.com.` and the apex).
pub struct Chain {
    pub resolver: MockResolver,
    pub anchors: RootAnchors,
    pub root: SignedZone,
    pub com: SignedZone,
    pub leaf: SignedZone,
}

impl Chain {
    pub fn new() -> Self {
        Self::with_flags(257, 257)
    }

    /// As [`Chain::new`] with the DNSKEY flags of the root's and
    /// `example.com.`'s only key (dnsdata-go `newKeyAuthChain`).
    pub fn with_flags(root_flags: u16, leaf_flags: u16) -> Self {
        Self::with_key_forms((root_flags, 3), (leaf_flags, 3))
    }

    /// As [`Chain::with_flags`] with the (flags, protocol) of each key.
    pub fn with_key_forms(root_form: (u16, u8), leaf_form: (u16, u8)) -> Self {
        let mut root = SignedZone::with_key_form(".", 1, root_form);
        let mut com = SignedZone::new("com.", 2);
        let mut leaf = SignedZone::with_key_form("example.com.", 3, leaf_form);
        root.add_ds("com.", &com.key.clone());
        com.add_ds("example.com.", &leaf.key.clone());
        leaf.add_signed("www.example.com.", 300, TYPE_A, "192.0.2.10");
        leaf.add_signed("example.com.", 300, TYPE_A, "192.0.2.1");

        let chain = Self {
            resolver: MockResolver::default(),
            anchors: trust_anchor(&root.key),
            root,
            com,
            leaf,
        };
        chain.serve(&chain.root, ".", TYPE_DNSKEY);
        chain.serve(&chain.root, "com.", TYPE_DS);
        chain.serve(&chain.com, "com.", TYPE_DNSKEY);
        chain.serve(&chain.com, "example.com.", TYPE_DS);
        chain.serve(&chain.leaf, "example.com.", TYPE_DNSKEY);
        chain.serve(&chain.leaf, "example.com.", TYPE_A);
        chain.serve(&chain.leaf, "www.example.com.", TYPE_A);
        chain
    }

    /// Answers (`name`, `rr_type`) with `z`'s RRset and its RRSIGs.
    pub fn serve(&self, z: &SignedZone, name: &str, rr_type: u16) {
        self.resolver
            .set(name, rr_type, z.rrset_with_sigs(name, rr_type));
    }

    /// A verifier over the chain at [`NOW`].
    pub fn verifier(&self) -> Verifier {
        builder(&self.resolver, self.anchors.clone())
            .build()
            .expect("verifier")
    }
}

impl Default for Chain {
    fn default() -> Self {
        Self::new()
    }
}

/// dnsdata-go `twoBranchChain`: two leaf zones under different TLDs, so
/// an alias can cross from `example.com.` (`src`) to `example.net.`
/// (`dst`). [`TwoBranch::new`] serves the delegations; tests add the
/// leaf answers.
pub struct TwoBranch {
    pub resolver: MockResolver,
    pub anchors: RootAnchors,
    pub root: SignedZone,
    pub com: SignedZone,
    pub net: SignedZone,
    pub src: SignedZone,
    pub dst: SignedZone,
}

impl TwoBranch {
    pub fn new() -> Self {
        let mut root = SignedZone::new(".", 1);
        let mut com = SignedZone::new("com.", 2);
        let mut net = SignedZone::new("net.", 4);
        let src = SignedZone::new("example.com.", 3);
        let dst = SignedZone::new("example.net.", 5);
        root.add_ds("com.", &com.key.clone());
        root.add_ds("net.", &net.key.clone());
        com.add_ds("example.com.", &src.key.clone());
        net.add_ds("example.net.", &dst.key.clone());
        let c = Self {
            resolver: MockResolver::default(),
            anchors: trust_anchor(&root.key),
            root,
            com,
            net,
            src,
            dst,
        };
        let r = &c.resolver;
        r.set(".", TYPE_DNSKEY, c.root.rrset_with_sigs(".", TYPE_DNSKEY));
        for (tld, z) in [("com.", &c.com), ("net.", &c.net)] {
            r.set(tld, TYPE_DS, c.root.rrset_with_sigs(tld, TYPE_DS));
            r.set(tld, TYPE_DNSKEY, z.rrset_with_sigs(tld, TYPE_DNSKEY));
        }
        for (parent, leaf) in [(&c.com, &c.src), (&c.net, &c.dst)] {
            let name = leaf.name.as_str();
            r.set(name, TYPE_DS, parent.rrset_with_sigs(name, TYPE_DS));
            r.set(name, TYPE_DNSKEY, leaf.rrset_with_sigs(name, TYPE_DNSKEY));
        }
        c
    }

    /// Validates (`qname`, `qtype`) at [`NOW`]; panics on an error.
    pub fn validate(&self, qname: &str, qtype: u16) -> ValidationResult {
        let v = builder(&self.resolver, self.anchors.clone())
            .build()
            .expect("verifier");
        block_on(v.validate(qname, qtype)).unwrap_or_else(|e| panic!("validate {qname}: {e}"))
    }
}

impl Default for TwoBranch {
    fn default() -> Self {
        Self::new()
    }
}

/// `rr` with the first octet of its RRSIG signature flipped.
pub fn tamper_rrsig(rr: &ResourceRecord) -> ResourceRecord {
    let mut sig = Rrsig::parse(&rr.value).expect("RRSIG");
    sig.signature[0] ^= 0x01;
    ResourceRecord::new(
        rr.label.clone(),
        rr.ttl,
        rr.class,
        rr.rr_type,
        sig.value_string(),
    )
}

/// `rrs` without its RRSIG records.
pub fn without_rrsigs(rrs: &[ResourceRecord]) -> Vec<ResourceRecord> {
    rrs.iter()
        .filter(|rr| rr.rr_type != TYPE_RRSIG)
        .cloned()
        .collect()
}

/// `rrs` without the RRSIGs not made by key tag `key_tag`.
pub fn only_sigs_by(rrs: &[ResourceRecord], key_tag: u16) -> Vec<ResourceRecord> {
    rrs.iter()
        .filter(|rr| {
            rr.rr_type != TYPE_RRSIG || Rrsig::parse(&rr.value).is_ok_and(|s| s.key_tag == key_tag)
        })
        .cloned()
        .collect()
}

/// The RRSIG records of `rrs`.
pub fn rrsigs_only(rrs: &[ResourceRecord]) -> Vec<ResourceRecord> {
    rrs.iter()
        .filter(|rr| rr.rr_type == TYPE_RRSIG)
        .cloned()
        .collect()
}

/// `rrs` with the signature of its first RRSIG tampered
/// ([`tamper_rrsig`]).
pub fn tamper_first_rrsig(rrs: &[ResourceRecord]) -> Vec<ResourceRecord> {
    let mut done = false;
    rrs.iter()
        .map(|rr| {
            if rr.rr_type == TYPE_RRSIG && !done {
                done = true;
                tamper_rrsig(rr)
            } else {
                rr.clone()
            }
        })
        .collect()
}

/// RFC 4648 §7 base32hex without padding, as NSEC3 owner labels use it.
pub fn base32hex(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 0x1f) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((acc << (5 - bits)) & 0x1f) as usize]));
    }
    out
}

/// The SHA-1 NSEC3 hash of `name` with no salt and no extra iterations.
pub fn nsec3_hash(name: &str) -> Vec<u8> {
    dnsdata::dnssec::compute_nsec3_hash(name, 1, 0, &[]).expect("NSEC3 hash")
}

/// `h<i>.example.com.` (dnsdata-go `chainName`).
pub fn chain_name(i: usize) -> String {
    format!("h{i}.example.com.")
}

/// Standard base64 with padding.
pub fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Upper-case hex.
pub fn hex_upper(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02X}")).collect()
}
