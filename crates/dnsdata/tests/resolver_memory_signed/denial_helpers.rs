//! Fixtures for the tests on what a denial record proves
//! (`wildcard_proof`, `denial_proof`, `denial_opt_out`,
//! `denial_expanded`): the helpers of dnsdata-go
//! `resolver/memory/wildcard_proof_test.go` and `denial_proof_test.go`.

use std::sync::Arc;

use super::*;
use dnsdata::types::{TYPE_DS, TYPE_NSEC3, rr_type_name};
use dnsdata::verifier::{CutDiscovery, QueryFuture, Resolver};

pub const MODES: [CutDiscovery; 2] = [CutDiscovery::Label, CutDiscovery::Signer];

/// How the zones deny names: NSEC, NSEC3, NSEC3 with Opt-Out.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Denial {
    Nsec,
    Nsec3,
    OptOut,
}

pub const DENIALS: [Denial; 3] = [Denial::Nsec, Denial::Nsec3, Denial::OptOut];

impl Denial {
    pub fn options(self) -> Options {
        options(match self {
            Denial::Nsec => None,
            Denial::Nsec3 => Some(Nsec3Options::default()),
            Denial::OptOut => Some(opt_out()),
        })
    }
}

/// A signed hierarchy; `tld` is its test. zone (or the zone a test takes
/// records from), whose RRsets have `sigs_per_rrset` RRSIGs each.
pub struct SignedTest {
    pub auth: Arc<Authority>,
    pub tld: Zone,
    pub root_ksk: Key,
    pub sigs_per_rrset: usize,
}

/// Whether `rr` is an RRSIG whose value starts with `covered`.
fn is_sig_over(rr: &ResourceRecord, covered: &str) -> bool {
    rr.rr_type == TYPE_RRSIG && rr.value.starts_with(covered)
}

impl SignedTest {
    /// The zone's `rr_type` RRset at `owner` and its RRSIGs, with their
    /// owner name replaced by `name`.
    pub fn relabelled(
        &self,
        owner: &str,
        rr_type: u16,
        name: &str,
    ) -> (Vec<ResourceRecord>, Vec<ResourceRecord>) {
        let covered = format!("{} ", rr_type_name(rr_type));
        let copies = |keep: &dyn Fn(&ResourceRecord) -> bool| -> Vec<ResourceRecord> {
            self.tld
                .all_records()
                .filter(|rr| rr.label == owner && keep(rr))
                .map(|rr| ResourceRecord::new(name, rr.ttl, rr.class, rr.rr_type, rr.value.clone()))
                .collect()
        };
        let rrset = copies(&|rr| rr.rr_type == rr_type);
        let sigs = copies(&|rr| is_sig_over(rr, &covered));
        assert!(!rrset.is_empty(), "no {covered}at {owner}");
        let want = self.sigs_per_rrset;
        assert_eq!(sigs.len(), want, "RRSIGs over {owner} {covered}");
        (rrset, sigs)
    }

    /// Every NSEC / NSEC3 of the zone with its RRSIGs.
    pub fn denials(&self) -> Vec<ResourceRecord> {
        self.tld
            .all_records()
            .filter(|rr| matches!(rr.rr_type, TYPE_NSEC | TYPE_NSEC3) || is_sig_over(rr, "NSEC"))
            .cloned()
            .collect()
    }

    /// The authority, with `answer` and every denial record of the zone
    /// as its answer to (`qname`, A).
    pub fn scripted(&self, qname: &str, answer: &[ResourceRecord]) -> Scripted {
        Scripted {
            qname: qname.to_string(),
            records: Some([answer, &self.denials()].concat()),
            ..self.honest()
        }
    }

    /// The authority as it is.
    pub fn honest(&self) -> Scripted {
        Scripted {
            auth: Arc::clone(&self.auth),
            qname: String::new(),
            qtype: TYPE_A,
            records: None,
            ds_records: None,
        }
    }

    pub fn validate(
        &self,
        resolver: impl Resolver + 'static,
        mode: CutDiscovery,
        qname: &str,
        qtype: u16,
    ) -> ValidationResult {
        validate(&self.verifier(resolver, mode, NOW), qname, qtype)
    }

    /// A verifier under the test's root key, at the time `now`.
    pub fn verifier(
        &self,
        resolver: impl Resolver + 'static,
        mode: CutDiscovery,
        now: i64,
    ) -> Verifier {
        let anchors = signer::root_anchors(std::slice::from_ref(&self.root_ksk)).expect("anchors");
        Verifier::builder()
            .resolver(resolver)
            .trust_anchors(anchors)
            .clock(move || now)
            .zone_handlers()
            .cut_discovery(mode)
            .build()
            .expect("verifier")
    }

    /// The [`outcome`] of the question `script` answers.
    pub fn run(&self, script: Scripted, mode: CutDiscovery) -> String {
        let (qname, qtype) = (script.qname.clone(), script.qtype);
        outcome(&self.validate(script, mode, &qname, qtype))
    }
}

/// Answers (`qname`, `qtype`) with `records` and every DS query below
/// test. with `ds_records`, when given; the authority answers the rest.
#[derive(Clone)]
pub struct Scripted {
    pub auth: Arc<Authority>,
    pub qname: String,
    pub qtype: u16,
    pub records: Option<Vec<ResourceRecord>>,
    pub ds_records: Option<Vec<ResourceRecord>>,
}

impl Resolver for Scripted {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        let is_answer = name == self.qname && qtype == self.qtype;
        let script = match (&self.records, &self.ds_records) {
            (Some(records), _) if is_answer => Some(records),
            (_, Some(records)) if qtype == TYPE_DS && name != "test." => Some(records),
            _ => None,
        };
        let mut resp = self.auth.respond(name, qtype);
        if let Some(records) = script {
            resp.rcode = 0;
            resp.records = records.clone();
        }
        Box::pin(std::future::ready(Ok(resp)))
    }
}

/// The verdict and, for Insecure and Bogus, the reason code and the name
/// it was decided at.
pub fn outcome(res: &ValidationResult) -> String {
    let code = res.reason_code.map_or("", |c| c.as_str());
    match res.verdict {
        Verdict::Insecure => format!("insecure {code} {}", res.insecure_at),
        Verdict::Bogus => format!("bogus {code} {}", res.bogus_at),
        v => v.as_str().to_string(),
    }
}

/// Whether `outcome` is that of an answer that proves nothing: neither a
/// proven answer nor an insecure delegation.
pub fn is_rejected(outcome: &str) -> bool {
    outcome == "indeterminate" || outcome.starts_with("bogus ")
}

/// The zones of [`build_denial_zones`] have every shape a denial depends
/// on: signed and unsigned delegations, also below an empty non-terminal,
/// a DNAME, wildcards, and names that do not exist.
const DENIAL_TLD_ZONE: &str = "$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.1
www A 192.0.2.10
www MX 10 mail.test.
x.ent A 192.0.2.3
*.w A 192.0.2.99
www.w A 192.0.2.11
www.w MX 10 mail.test.
u.w NS ns.u.test.
*.wc CNAME www.child.test.
s.*.we A 192.0.2.12
d DNAME child.test.
u NS ns.u.test.
ns.u A 192.0.2.60
v.vent NS ns.u.test.
al CNAME www.child.test.
an CNAME nope.child.test.
au CNAME www.u.test.
ad CNAME www.d.test.
child NS ns.child.test.
ns.child A 192.0.2.50
s.deep NS ns.child.test.
";

const DENIAL_CHILD_ZONE: &str = "$TTL 3600
@ SOA ns.child.test. hostmaster.child.test. 1 7200 3600 1209600 300
@ NS ns.child.test.
@ A 192.0.2.51
www A 192.0.2.52
sub NS ns.u.test.
";

/// Signs the root, test., and its signed children child.test. and
/// s.deep.test., all with the same kind of denial.
pub fn build_denial_zones(denial: Denial) -> SignedTest {
    build_denial_zones_with(&denial.options())
}

/// [`build_denial_zones`] with the options of the signer.
pub fn build_denial_zones_with(opts: &Options) -> SignedTest {
    let root_ksk = fixed_key(".", "root-ksk", FLAGS_KSK);
    let tld_ksk = fixed_key("test.", "test-ksk", FLAGS_KSK);
    let mut tld_text = DENIAL_TLD_ZONE.to_string();
    let mut children = Vec::new();
    for apex in ["child.test.", "s.deep.test."] {
        let key = fixed_key(apex, &format!("denial-{apex}"), FLAGS_KSK);
        tld_text += &format!("{apex} 3600 DS {}\n", ds(&key));
        let zone = read_zone(&format!("$ORIGIN {apex}\n{DENIAL_CHILD_ZONE}"));
        children.push((apex, sign(&zone, apex, &[key], opts)));
    }
    let root = read_zone(&format!(
        ". 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
unsigned. 86400 NS ns.test.
test. 86400 NS ns.test.
test. 86400 DS {}
",
        ds(&tld_ksk)
    ));
    let root = sign(&root, ".", std::slice::from_ref(&root_ksk), opts);
    let tld = sign(&read_zone(&tld_text), "test.", &[tld_ksk], opts);
    let mut auth = Authority::builder().zone(".", &root).zone("test.", &tld);
    for (apex, zone) in &children {
        auth = auth.zone(apex, zone);
    }
    SignedTest {
        auth: Arc::new(auth.build().expect("authority")),
        tld,
        root_ksk,
        sigs_per_rrset: 1,
    }
}
