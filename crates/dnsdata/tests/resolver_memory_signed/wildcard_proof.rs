//! dnsdata-go `resolver/memory/wildcard_proof_test.go`.
//!
//! A wildcard RRset answers a name only when the next closer name does
//! not exist (RFC 4035 §5.3.4, RFC 5155 §8.8). The tests here present the
//! zone's own wildcard RRset, relabelled, at names it must not answer,
//! together with every denial record of the zone, and check that the
//! answers a wildcard may give still validate.

use std::sync::Arc;

use super::*;
use dnsdata::types::{TYPE_DS, TYPE_NSEC3, rr_type_name};
use dnsdata::verifier::{CutDiscovery, QueryFuture, Resolver, WildcardInfo};

const MODES: [CutDiscovery; 2] = [CutDiscovery::Label, CutDiscovery::Signer];

const ZONE_TEXT: &str = "$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.1
* A 192.0.2.99
same A 192.0.2.99
sub A 192.0.2.2
x.ent A 192.0.2.3
*.wc CNAME ns.test.
sub.wc A 192.0.2.4
x.ent.wc A 192.0.2.5
*.wd DNAME same.test.
sub.wd A 192.0.2.6
x.ent.wd A 192.0.2.7
";

/// How the zones deny names: NSEC, NSEC3, NSEC3 with Opt-Out.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Denial {
    Nsec,
    Nsec3,
    OptOut,
}

const DENIALS: [Denial; 3] = [Denial::Nsec, Denial::Nsec3, Denial::OptOut];

impl Denial {
    fn options(self) -> Options {
        options(match self {
            Denial::Nsec => None,
            Denial::Nsec3 => Some(Nsec3Options::default()),
            Denial::OptOut => Some(opt_out()),
        })
    }
}

/// The root and test., signed with two ZSKs so that every RRset of test.
/// has two valid RRSIGs.
struct WildcardProof {
    auth: Arc<Authority>,
    tld: Zone,
    root_ksk: Key,
}

fn build(denial: Denial) -> WildcardProof {
    let opts = denial.options();
    let root_ksk = fixed_key(".", "root-ksk", FLAGS_KSK);
    let tld_keys = [
        fixed_key("test.", "test-ksk", FLAGS_KSK),
        fixed_key("test.", "wildcard-zsk-1", FLAGS_ZSK),
        fixed_key("test.", "wildcard-zsk-2", FLAGS_ZSK),
    ];
    let root = read_zone(&format!(
        ". 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS {}
",
        ds(&tld_keys[0])
    ));
    let tld = sign(&read_zone(ZONE_TEXT), "test.", &tld_keys, &opts);
    let root = sign(&root, ".", std::slice::from_ref(&root_ksk), &opts);
    let auth = Authority::builder()
        .zone(".", &root)
        .zone("test.", &tld)
        .build()
        .expect("authority");
    WildcardProof {
        auth: Arc::new(auth),
        tld,
        root_ksk,
    }
}

/// Whether `rr` is an RRSIG whose value starts with `covered`.
fn is_sig_over(rr: &ResourceRecord, covered: &str) -> bool {
    rr.rr_type == TYPE_RRSIG && rr.value.starts_with(covered)
}

impl WildcardProof {
    /// The zone's `rr_type` RRset at `owner` and its two RRSIGs, with
    /// their owner name replaced by `name`.
    fn relabelled(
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
        assert_eq!(sigs.len(), 2, "RRSIGs over {owner} {covered}");
        (rrset, sigs)
    }

    /// Every NSEC / NSEC3 of the zone with its RRSIGs.
    fn denials(&self) -> Vec<ResourceRecord> {
        self.tld
            .all_records()
            .filter(|rr| matches!(rr.rr_type, TYPE_NSEC | TYPE_NSEC3) || is_sig_over(rr, "NSEC"))
            .cloned()
            .collect()
    }

    /// The authority, with `answer` and every denial record of the zone
    /// as its answer to (`qname`, A).
    fn scripted(&self, qname: &str, answer: &[ResourceRecord]) -> Scripted {
        Scripted {
            auth: Arc::clone(&self.auth),
            qname: qname.to_string(),
            records: Some([answer, &self.denials()].concat()),
            no_ds: false,
        }
    }

    /// The authority as it is.
    fn honest(&self) -> Scripted {
        Scripted {
            records: None,
            ..self.scripted(".", &[])
        }
    }

    fn validate(
        &self,
        resolver: Scripted,
        mode: CutDiscovery,
        qname: &str,
        qtype: u16,
    ) -> ValidationResult {
        let anchors = signer::root_anchors(std::slice::from_ref(&self.root_ksk)).expect("anchors");
        let v = Verifier::builder()
            .resolver(resolver)
            .trust_anchors(anchors)
            .clock(|| NOW)
            .zone_handlers()
            .cut_discovery(mode)
            .build()
            .expect("verifier");
        validate(&v, qname, qtype)
    }
}

/// Answers (`qname`, A) with `records` and, with `no_ds`, every DS query
/// below test. with nothing; the authority answers the rest.
struct Scripted {
    auth: Arc<Authority>,
    qname: String,
    records: Option<Vec<ResourceRecord>>,
    no_ds: bool,
}

impl Resolver for Scripted {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        let mut resp = self.auth.respond(name, qtype);
        match &self.records {
            Some(records) if name == self.qname && qtype == TYPE_A => {
                resp.rcode = 0;
                resp.records = records.clone();
            }
            _ if self.no_ds && qtype == TYPE_DS && name != "test." => {
                resp.rcode = 0;
                resp.records = Vec::new();
            }
            _ => {}
        }
        Box::pin(std::future::ready(Ok(resp)))
    }
}

/// Index of the fields of an RRSIG's presentation form.
const LABELS: usize = 2;
const KEY_TAG: usize = 6;
const SIGNER: usize = 7;

/// `sig` with fields replaced, so that it no longer verifies.
fn broken_sig(sig: &ResourceRecord, fields: &[(usize, &str)]) -> ResourceRecord {
    let mut parts: Vec<&str> = sig.value.split_whitespace().collect();
    for &(i, v) in fields {
        parts[i] = v;
    }
    let value = parts.join(" ");
    ResourceRecord::new(&sig.label, sig.ttl, sig.class, sig.rr_type, value)
}

/// The answer alone, and with one broken RRSIG before and after the valid
/// ones, for each of `variants`.
fn with_broken(
    rrset: &[ResourceRecord],
    sigs: &[ResourceRecord],
    variants: &[&[(usize, &str)]],
) -> Vec<(String, Vec<ResourceRecord>)> {
    let mut out = vec![("alone".to_string(), [rrset, sigs].concat())];
    for fields in variants {
        let broken = [broken_sig(&sigs[0], fields)];
        out.push((
            format!("broken first {fields:?}"),
            [rrset, &broken, sigs].concat(),
        ));
        out.push((
            format!("broken last {fields:?}"),
            [rrset, sigs, &broken].concat(),
        ));
    }
    out
}

fn source(wildcard: Option<&WildcardInfo>) -> Option<&str> {
    wildcard.map(|w| w.source.as_str())
}

/// Go `TestWildcardProof_ReplayIsNotSecure`: a wildcard RRset at a name
/// whose next closer name exists, as a record of its own (sub) or as an
/// empty non-terminal (ent), directly and through a CNAME and a DNAME
/// hop. The broken RRSIG's Labels field is one more than the wildcard's
/// own: the next closer name taken from it is one label too long.
#[test]
fn replay_is_not_secure() {
    let cases = [
        ("x.sub.test.", "*.test.", "x.sub.test.", TYPE_A, "2"),
        ("x.ent.test.", "*.test.", "x.ent.test.", TYPE_A, "2"),
        ("ent.test.", "*.test.", "ent.test.", TYPE_A, "2"),
        (
            "y.sub.wc.test.",
            "*.wc.test.",
            "y.sub.wc.test.",
            TYPE_CNAME,
            "3",
        ),
        (
            "x.ent.wc.test.",
            "*.wc.test.",
            "x.ent.wc.test.",
            TYPE_CNAME,
            "3",
        ),
        (
            "q.y.sub.wd.test.",
            "*.wd.test.",
            "y.sub.wd.test.",
            TYPE_DNAME,
            "3",
        ),
        (
            "x.ent.wd.test.",
            "*.wd.test.",
            "ent.wd.test.",
            TYPE_DNAME,
            "3",
        ),
    ];
    let mut failures = Vec::new();
    for denial in DENIALS {
        let w = build(denial);
        for (qname, wildcard, owner, rr_type, labels) in cases {
            let (rrset, sigs) = w.relabelled(wildcard, rr_type, owner);
            let variants: [&[(usize, &str)]; 3] = [
                &[(LABELS, labels)],
                &[(LABELS, labels), (KEY_TAG, "1")],
                &[(LABELS, labels), (SIGNER, "other.test.")],
            ];
            for (what, records) in with_broken(&rrset, &sigs, &variants) {
                for mode in MODES {
                    let resolver = Scripted {
                        no_ds: true,
                        ..w.scripted(qname, &records)
                    };
                    let res = w.validate(resolver, mode, qname, TYPE_A);
                    let missing = res.verdict == Verdict::Bogus
                        && res.reason_code == Some(ReasonCode::WildcardProofMissing);
                    // An Opt-Out span makes some of these Insecure.
                    let ok = missing || denial == Denial::OptOut && res.verdict != Verdict::Secure;
                    if !ok {
                        failures.push(format!(
                            "{denial:?} {mode:?} {qname} {what}: {:?} {:?}",
                            res.verdict, res.reason_code
                        ));
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Go `TestWildcardProof_HonestAnswersValidate`: what a wildcard may
/// answer, and the denials next to it, as the authority gives them. Under
/// Opt-Out a name that does not exist is Insecure (RFC 5155 §9.2).
#[test]
fn honest_answers_validate() {
    let (secure, no_data) = (Verdict::Secure, Verdict::SecureNoData);
    let wild = Some("*.test.");
    let cases = [
        ("y.test.", TYPE_A, secure, wild, false),
        ("a.b.test.", TYPE_A, secure, wild, false),
        ("x.ent.test.", TYPE_A, secure, None, true),
        ("sub.test.", TYPE_A, secure, None, true),
        ("y.test.", TYPE_MX, no_data, None, false),
        ("a.b.test.", TYPE_MX, no_data, None, false),
        ("ent.test.", TYPE_A, no_data, None, true),
        ("x.sub.test.", TYPE_A, Verdict::SecureNxDomain, None, false),
    ];
    for denial in DENIALS {
        let w = build(denial);
        for mode in MODES {
            for (qname, qtype, verdict, wildcard, exists) in cases {
                let want = if denial == Denial::OptOut && !exists {
                    (Verdict::Insecure, None)
                } else {
                    (verdict, wildcard)
                };
                let res = w.validate(w.honest(), mode, qname, qtype);
                assert_eq!(
                    (res.verdict, source(res.wildcard.as_ref())),
                    want,
                    "{denial:?} {mode:?} {qname} {qtype}: {res:?}"
                );
            }
        }
    }
}

/// Go `TestWildcardProof_AliasHops`: a wildcard CNAME and DNAME whose
/// next closer name is absent, with a broken RRSIG on either side.
#[test]
fn alias_hops_are_followed() {
    let cases = [
        ("a.b.wc.test.", "*.wc.test.", "a.b.wc.test.", TYPE_CNAME),
        ("q.a.b.wd.test.", "*.wd.test.", "a.b.wd.test.", TYPE_DNAME),
    ];
    for denial in [Denial::Nsec, Denial::Nsec3] {
        let w = build(denial);
        for (qname, wildcard, owner, rr_type) in cases {
            let (rrset, sigs) = w.relabelled(wildcard, rr_type, owner);
            for (what, records) in with_broken(&rrset, &sigs, &[&[(LABELS, "3")]]) {
                for mode in MODES {
                    let res = w.validate(w.scripted(qname, &records), mode, qname, TYPE_A);
                    let hops: Vec<_> = res
                        .aliases
                        .iter()
                        .map(|a| (a.verdict, source(a.wildcard.as_ref())))
                        .collect();
                    assert_eq!(
                        hops,
                        [(Verdict::Secure, Some(wildcard))],
                        "{denial:?} {mode:?} {qname} {what}: {:?} {:?}",
                        res.verdict,
                        res.reason_code
                    );
                }
            }
        }
    }
}

/// Go `TestWildcardProof_WildcardOwner`: a name whose left-most label is
/// an asterisk. The Labels field does not count that label (RFC 4034
/// §3.1.3), so the wildcard's own RRset is not a synthesised one; below
/// another name, the wildcard still needs its proof.
#[test]
fn wildcard_owner_is_not_synthesised() {
    for denial in DENIALS {
        let w = build(denial);
        for mode in MODES {
            for (qname, qtype) in [("*.test.", TYPE_A), ("*.wc.test.", TYPE_CNAME)] {
                let res = w.validate(w.honest(), mode, qname, qtype);
                let got = (res.verdict, source(res.wildcard.as_ref()));
                assert_eq!(
                    got,
                    (Verdict::Secure, None),
                    "{denial:?} {mode:?} {qname}: {:?}",
                    res.reason_code
                );
            }
            if denial == Denial::OptOut {
                continue;
            }
            let res = w.validate(w.honest(), mode, "*.b.test.", TYPE_A);
            let got = (res.verdict, source(res.wildcard.as_ref()));
            assert_eq!(
                got,
                (Verdict::Secure, Some("*.test.")),
                "{denial:?} {mode:?}"
            );
            for owner in ["*.sub.test.", "*.ent.test."] {
                let (rrset, sigs) = w.relabelled("*.test.", TYPE_A, owner);
                let resolver = Scripted {
                    no_ds: true,
                    ..w.scripted(owner, &[rrset, sigs].concat())
                };
                let res = w.validate(resolver, mode, owner, TYPE_A);
                assert_eq!(res.verdict, Verdict::Bogus, "{denial:?} {mode:?} {owner}");
            }
        }
    }
}

/// Go `TestWildcardProof_BelowTheRoot`: a wildcard just below the root of
/// a private hierarchy, whose owner is `*.`.
#[test]
fn wildcard_below_the_root() {
    let root_ksk = fixed_key(".", "root-ksk", FLAGS_KSK);
    let text = ". 86400 SOA ns.host. hostmaster.host. 1 1800 900 604800 86400
. 86400 NS ns.host.
ns.host. 86400 A 192.0.2.1
*. 86400 A 192.0.2.99
";
    for denial in [Denial::Nsec, Denial::Nsec3] {
        let keys = std::slice::from_ref(&root_ksk);
        let root = sign(&read_zone(text), ".", keys, &denial.options());
        let auth = Authority::builder().zone(".", &root).build();
        let w = WildcardProof {
            auth: Arc::new(auth.expect("authority")),
            tld: root,
            root_ksk: fixed_key(".", "root-ksk", FLAGS_KSK),
        };
        for mode in MODES {
            for (qname, wildcard) in [
                ("foo.", Some("*.")),
                ("a.foo.", Some("*.")),
                ("*.", None),
                ("ns.host.", None),
            ] {
                let res = w.validate(w.honest(), mode, qname, TYPE_A);
                let got = (res.verdict, source(res.wildcard.as_ref()));
                assert_eq!(
                    got,
                    (Verdict::Secure, wildcard),
                    "{denial:?} {mode:?} {qname}: {:?}",
                    res.reason_code
                );
            }
        }
    }
}

/// Go `TestWildcardProof_OnlyVerifiedLabelsCount`: next to valid RRSIGs,
/// one that does not verify changes neither the verdict nor the wildcard
/// reported; and an RRset signed at its own name is not a synthesised
/// one, even next to a valid RRSIG of a wildcard with the same data.
#[test]
fn only_verified_labels_count() {
    for denial in [Denial::Nsec, Denial::Nsec3] {
        let w = build(denial);
        let wild = Some("*.test.");
        let (rrset, sigs) = w.relabelled("*.test.", TYPE_A, "a.b.test.");
        let (own, own_sigs) = w.relabelled("same.test.", TYPE_A, "same.test.");
        let (_, wild_sigs) = w.relabelled("*.test.", TYPE_A, "same.test.");
        let variants: [&[(usize, &str)]; 3] =
            [&[(LABELS, "0")], &[(LABELS, "2")], &[(LABELS, "3")]];
        let mut answers: Vec<(String, &str, Option<&str>, Vec<ResourceRecord>)> =
            with_broken(&rrset, &sigs, &variants)
                .into_iter()
                .map(|(what, records)| (what, "a.b.test.", wild, records))
                .collect();
        let one = [&rrset[..], &sigs[..1]].concat();
        answers.push(("one RRSIG".to_string(), "a.b.test.", wild, one));
        for (what, records) in [
            ("own first", [&own[..], &own_sigs, &wild_sigs].concat()),
            ("own last", [&own[..], &wild_sigs, &own_sigs].concat()),
        ] {
            answers.push((what.to_string(), "same.test.", None, records));
        }
        for (what, qname, wildcard, records) in &answers {
            for mode in MODES {
                let res = w.validate(w.scripted(qname, records), mode, qname, TYPE_A);
                assert_eq!(
                    (res.verdict, source(res.wildcard.as_ref())),
                    (Verdict::Secure, *wildcard),
                    "{denial:?} {mode:?} {what}: {:?}",
                    res.reason_code
                );
            }
        }
    }
}
