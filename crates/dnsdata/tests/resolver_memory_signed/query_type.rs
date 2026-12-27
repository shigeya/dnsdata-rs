//! dnsdata-go `resolver/memory/query_type_test.go`: queries of the types
//! that are about the queried name itself: CNAME, the types next to a
//! CNAME, *, and NSEC at a zone cut.

use std::sync::Arc;

use super::cut_discovery::without_evidence;
use super::denial_helpers::*;
use super::*;
use dnsdata::types::TYPE_DS;
use dnsdata::verifier::{QueryFuture, Resolver};

const TYPE_FIRST_META: u16 = 128;
const TYPE_AXFR: u16 = 252;
const TYPE_ANY: u16 = 255;

/// Answers as the authority does, leaving out the records `drop` selects.
struct Without {
    auth: Arc<Authority>,
    drop: fn(&ResourceRecord) -> bool,
}

impl Resolver for Without {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        let mut resp = self.auth.respond(name, qtype);
        resp.records.retain(|rr| !(self.drop)(rr));
        Box::pin(std::future::ready(Ok(resp)))
    }
}

/// At the owner of a CNAME, a query for * is not restarted at the target
/// (RFC 1034 §3.6.2), and one for a type that is next to a CNAME (RFC 4035
/// §2.5) is answered from the type bitmap.
#[test]
fn at_the_owner_of_a_cname() {
    const UNPROVEN: &str = "indeterminate";
    let mut failures = Vec::new();
    for denial in DENIALS {
        let w = build_denial_zones(denial);
        let (nsec, wild_nsec) = match denial {
            Denial::Nsec => ("secure", "secure"),
            Denial::Nsec3 => ("secure-nodata", "secure-nodata"),
            Denial::OptOut => ("secure-nodata", "insecure opt-out q.wc.test."),
        };
        for mode in MODES {
            for (qname, qtype, want, aliases) in [
                ("al.test.", TYPE_CNAME, "secure", 0),
                ("al.test.", TYPE_NSEC, nsec, 0),
                ("q.wc.test.", TYPE_NSEC, wild_nsec, 0),
                ("al.test.", TYPE_ANY, UNPROVEN, 0),
                ("an.test.", TYPE_ANY, UNPROVEN, 0),
                ("an.test.", TYPE_FIRST_META, UNPROVEN, 0),
                ("an.test.", TYPE_CNAME, "secure", 0),
                ("al.test.", TYPE_A, "secure", 1),
            ] {
                let res = w.validate(w.honest(), mode, qname, qtype);
                let got = (outcome(&res), res.aliases.len());
                if got != (want.to_string(), aliases) {
                    failures.push(format!(
                        "{denial:?} {mode:?} {qname} type {qtype}: {got:?}, want {want} {aliases}"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The answer from a wildcard CNAME has the NSEC3 covering the next closer
/// name, not the one matching the closest encloser (RFC 5155 §7.2.6), so a
/// name in an Opt-Out span is found Insecure (§9.2) when the CNAME is
/// verified as an expansion, and is Indeterminate for the types that are not
/// decided from the CNAME. Both cut discoveries give the same result.
#[test]
fn a_wildcard_cname_under_opt_out() {
    const INSECURE: &str = "insecure opt-out q.wc.test.";
    const UNPROVEN: &str = "indeterminate";
    let w = build_denial_zones(Denial::OptOut);
    for (qtype, want) in [
        (TYPE_A, INSECURE),
        (TYPE_MX, INSECURE),
        (TYPE_DS, INSECURE),
        (TYPE_RRSIG, UNPROVEN),
        (TYPE_ANY, UNPROVEN),
        (TYPE_AXFR, UNPROVEN),
    ] {
        for qname in ["q.wc.test.", "r.q.wc.test."] {
            let [by_label, by_signer] = MODES.map(|m| w.validate(w.honest(), m, qname, qtype));
            assert_eq!(outcome(&by_label), want, "{qname} type {qtype}");
            assert_eq!(
                without_evidence(&by_signer),
                without_evidence(&by_label),
                "{qname} type {qtype}"
            );
        }
    }
}

/// A name below a DNAME has a CNAME, the synthesised one (RFC 6672 §3.1),
/// so a query for the CNAME is not about the DNAME's target, and nothing
/// there denies it. The synthesised CNAME has no RRSIG, so it is not
/// Secure either.
#[test]
fn the_cname_below_a_dname() {
    type Drop = fn(&ResourceRecord) -> bool;
    let nothing: Drop = |_| false;
    let the_cname: Drop = |rr| rr.rr_type == TYPE_CNAME && rr.label.ends_with(".d.test.");
    let the_sigs: Drop = |rr| rr.rr_type == TYPE_RRSIG && rr.label == "d.test.";
    let mut failures = Vec::new();
    for denial in DENIALS {
        let w = build_denial_zones(denial);
        for mode in MODES {
            for qname in ["www.d.test.", "nope.d.test."] {
                for (what, drop, want) in [
                    ("nothing", nothing, "indeterminate"),
                    ("the CNAME", the_cname, "indeterminate"),
                    ("the RRSIGs", the_sigs, "bogus no-rrsig test."),
                ] {
                    let auth = Arc::clone(&w.auth);
                    let res = w.validate(Without { auth, drop }, mode, qname, TYPE_CNAME);
                    let (got, aliases) = (outcome(&res), res.aliases.len());
                    if got != want || aliases != 0 {
                        failures.push(format!(
                            "{denial:?} {mode:?} {qname} without {what}: \
                             {got}, {aliases} aliases, want {want}, none"
                        ));
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A server of both zones may answer a query for the NSEC at a zone cut
/// with the parent's record, the child's, or both (RFC 4035 §3). The
/// parent's does not list the types at the name, so it is not the Secure
/// answer.
#[test]
fn the_nsec_at_a_zone_cut() {
    let w = build_denial_zones(Denial::Nsec);
    let mut failures = Vec::new();
    let mut check = |what: String, got: String, allowed: &[&str]| {
        if !allowed.contains(&got.as_str()) {
            failures.push(format!("{what}: {got}, want one of {allowed:?}"));
        }
    };
    let childs = w.auth.respond("child.test.", TYPE_NSEC).records;
    for mode in MODES {
        let got = outcome(&w.validate(w.honest(), mode, "child.test.", TYPE_NSEC));
        check(format!("{mode:?} the child's"), got, &["secure"]);
        for (qname, extra, want) in [
            ("child.test.", &[][..], "indeterminate"),
            ("child.test.", &childs[..], "indeterminate"),
            ("u.test.", &[][..], "insecure no-ds u.test."),
        ] {
            let mut records = w.denials();
            records.retain(|rr| rr.label == qname);
            records.extend_from_slice(extra);
            let what = format!("{mode:?} {qname}, {} of the child's", extra.len());
            let script = Scripted {
                qname: qname.to_string(),
                qtype: TYPE_NSEC,
                records: Some(records),
                ..w.honest()
            };
            check(what.clone(), w.run(script.clone(), mode), &[want]);
            // Without the DS answers the walk stays in the parent.
            let script = Scripted {
                ds_records: Some(Vec::new()),
                ..script
            };
            let got = w.run(script, mode);
            check(format!("{what}, no DS"), got, &[want, "indeterminate"]);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
