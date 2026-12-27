//! dnsdata-go `resolver/memory/denial_proof_test.go`: what an authentic
//! NSEC or NSEC3 record proves, and what it does not (RFC 4035 §5.4,
//! RFC 5155 §8, RFC 6840 §4).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::denial_helpers::*;
use super::*;
use dnsdata::types::{TYPE_DS, TYPE_NS, string_to_rr_type};
use dnsdata::verifier::{CutDiscovery, QueryFuture, Resolver};

/// Name and type; the outcome with NSEC, with NSEC3 and with NSEC3
/// Opt-Out, the same with either `CutDiscovery`. Under Opt-Out a name whose next closer name is only covered is
/// Insecure (RFC 5155 §9.2). A wildcard that is an empty non-terminal
/// (`*.we.test.`) exists (RFC 4592 §2.2.2), so the names it applies to have
/// no data but are not NXDOMAIN. The DS of `child.test.` is data of the
/// parent (RFC 4035 §2.4), and an RRSIG is not signed itself (§2.2).
const HONEST: &str = "
www.test. A | secure | secure | secure
www.test. TXT | secure-nodata | secure-nodata | secure-nodata
www.test. DS | secure-nodata | secure-nodata | secure-nodata
nope.test. A | secure-nxdomain | secure-nxdomain | insecure opt-out nope.test.
a.nope.test. A | secure-nxdomain | secure-nxdomain | insecure opt-out nope.test.
nope.test. DS | secure-nxdomain | secure-nxdomain | insecure opt-out nope.test.
a.www.test. A | secure-nxdomain | secure-nxdomain | insecure opt-out a.www.test.
ent.test. A | secure-nodata | secure-nodata | secure-nodata
ent.test. DS | secure-nodata | secure-nodata | secure-nodata
x.ent.test. A | secure | secure | secure
y.ent.test. A | secure-nxdomain | secure-nxdomain | insecure opt-out y.ent.test.
deep.test. A | secure-nodata | secure-nodata | secure-nodata
vent.test. A | secure-nodata | secure-nodata | insecure opt-out vent.test.
y.vent.test. A | secure-nxdomain | secure-nxdomain | insecure opt-out vent.test.
w.test. A | secure-nodata | secure-nodata | secure-nodata
q.w.test. A | secure | secure | insecure opt-out q.w.test.
r.q.w.test. A | secure | secure | insecure opt-out q.w.test.
q.w.test. MX | secure-nodata | secure-nodata | insecure opt-out q.w.test.
q.w.test. DS | secure-nodata | secure-nodata | insecure opt-out q.w.test.
*.w.test. A | secure | secure | secure
*.w.test. MX | secure-nodata | secure-nodata | secure-nodata
a.www.w.test. A | secure-nxdomain | secure-nxdomain | insecure opt-out a.www.w.test.
q.wc.test. A | secure | secure | insecure opt-out q.wc.test.
r.q.wc.test. A | secure | secure | insecure opt-out q.wc.test.
q.wc.test. MX | secure-nodata | secure-nodata | insecure opt-out q.wc.test.
q.we.test. A | secure-nodata | secure-nodata | insecure opt-out q.we.test.
r.q.we.test. A | secure-nodata | secure-nodata | insecure opt-out q.we.test.
*.we.test. A | secure-nodata | secure-nodata | secure-nodata
s.*.we.test. A | secure | secure | secure
r.*.we.test. A | secure-nxdomain | secure-nxdomain | insecure opt-out r.*.we.test.
d.test. A | secure-nodata | secure-nodata | secure-nodata
d.test. DNAME | secure | secure | secure
www.d.test. A | secure | secure | secure
www.d.test. MX | secure-nodata | secure-nodata | secure-nodata
nope.d.test. A | secure-nxdomain | secure-nxdomain | insecure opt-out nope.child.test.
al.test. A | secure | secure | secure
ad.test. A | secure | secure | secure
au.test. A | insecure no-ds u.test. | insecure no-ds u.test. | insecure opt-out u.test.
child.test. A | secure | secure | secure
child.test. NS | secure | secure | secure
child.test. MX | secure-nodata | secure-nodata | secure-nodata
child.test. DS | secure | secure | secure
s.deep.test. DS | secure | secure | secure
test. DS | secure | secure | secure
www.test. RRSIG | indeterminate | indeterminate | indeterminate
child.test. RRSIG | indeterminate | indeterminate | indeterminate
www.child.test. RRSIG | indeterminate | indeterminate | indeterminate
. RRSIG | indeterminate | indeterminate | indeterminate
nope.test. RRSIG | secure-nxdomain | secure-nxdomain | insecure opt-out nope.test.
www.child.test. A | secure | secure | secure
www.child.test. MX | secure-nodata | secure-nodata | secure-nodata
nope.child.test. A | secure-nxdomain | secure-nxdomain | insecure opt-out nope.child.test.
www.s.deep.test. A | secure | secure | secure
nope.s.deep.test. A | secure-nxdomain | secure-nxdomain | insecure opt-out nope.s.deep.test.
u.test. A | insecure no-ds u.test. | insecure no-ds u.test. | insecure opt-out u.test.
u.test. NS | insecure no-ds u.test. | insecure no-ds u.test. | insecure opt-out u.test.
u.test. DS | insecure no-ds u.test. | insecure no-ds u.test. | insecure opt-out u.test.
a.b.u.test. A | insecure no-ds u.test. | insecure no-ds u.test. | insecure opt-out u.test.
v.vent.test. A | insecure no-ds v.vent.test. | insecure no-ds v.vent.test. | insecure opt-out vent.test.
a.u.w.test. A | insecure no-ds u.w.test. | insecure no-ds u.w.test. | insecure opt-out u.w.test.
a.sub.child.test. A | insecure no-ds sub.child.test. | insecure no-ds sub.child.test. | insecure opt-out sub.child.test.
. NS | secure | secure | secure
. MX | secure-nodata | secure-nodata | secure-nodata
. DS | secure-nodata | secure-nodata | secure-nodata
test. SOA | secure | secure | secure
test. MX | secure-nodata | secure-nodata | secure-nodata
nope. A | secure-nxdomain | secure-nxdomain | insecure opt-out nope.
a.nope. A | secure-nxdomain | secure-nxdomain | insecure opt-out nope.
zz. A | secure-nxdomain | secure-nxdomain | insecure opt-out zz.
nope. DS | secure-nxdomain | secure-nxdomain | insecure opt-out nope.
unsigned. A | insecure no-ds unsigned. | insecure no-ds unsigned. | insecure opt-out unsigned.
www.unsigned. A | insecure no-ds unsigned. | insecure no-ds unsigned. | insecure opt-out unsigned.
";
const HONEST_CASES: usize = 72;

/// Go `TestDenialProof_HonestAnswers`: the outcome of the authority's own
/// answers, for each kind of denial and with either cut discovery.
#[test]
fn honest_answers() {
    let rows: Vec<Vec<&str>> = HONEST
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| line.split(" | ").collect())
        .collect();
    assert_eq!(rows.len(), HONEST_CASES);
    let mut failures = Vec::new();
    for (i, denial) in DENIALS.into_iter().enumerate() {
        let w = build_denial_zones(denial);
        for mode in MODES {
            for row in &rows {
                let (qname, qtype) = row[0].split_once(' ').expect("name and type");
                let want = row[1 + i];
                let script = Scripted {
                    qname: qname.to_string(),
                    qtype: string_to_rr_type(qtype).expect("type"),
                    ..w.honest()
                };
                let got = w.run(script, mode);
                if got != want {
                    failures.push(format!(
                        "{denial:?} {mode:?} {}: {got}, want {want}",
                        row[0]
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Go `TestDenialProof_ParentDoesNotDenyBelowTheCut`: the NSEC / NSEC3 of
/// a delegation point or of a DNAME owner says nothing about the names
/// below it, nor, for a delegation, about the types at it other than DS
/// (RFC 6840 §4.1, RFC 5155 §8.3). Every denial record of test. is
/// presented for names that exist, with the DS and DNAME answers left out.
#[test]
fn parent_does_not_deny_below_the_cut() {
    let mut failures = Vec::new();
    for denial in [Denial::Nsec, Denial::Nsec3] {
        let w = build_denial_zones(denial);
        for (qname, qtype) in [
            ("child.test.", TYPE_A),
            ("child.test.", TYPE_NS),
            ("www.child.test.", TYPE_A),
            ("s.deep.test.", TYPE_A),
            ("www.s.deep.test.", TYPE_A),
            ("www.d.test.", TYPE_A),
        ] {
            for mode in MODES {
                let script = Scripted {
                    qtype,
                    ds_records: Some(Vec::new()),
                    ..w.scripted(qname, &[])
                };
                let got = w.run(script, mode);
                if !is_rejected(&got) {
                    failures.push(format!("{denial:?} {mode:?} {qname} {qtype}: {got}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Go `TestDenialProof_AliasIsNotFollowedForItself`: a query for the CNAME
/// at a name, or for a type that is next to one (RFC 4035 §2.5), is about
/// that name. When the answer lacks the record, what the CNAME leads to
/// says nothing about it.
#[test]
fn an_alias_is_not_followed_for_itself() {
    const ALIAS: &str = "al.test.";
    let mut failures = Vec::new();
    for denial in DENIALS {
        let w = build_denial_zones(denial);
        for mode in MODES {
            for qtype in [TYPE_CNAME, TYPE_NSEC, TYPE_RRSIG] {
                let honest = outcome(&w.validate(w.honest(), mode, ALIAS, qtype));
                for (what, records) in [("nothing", Vec::new()), ("denials", w.denials())] {
                    let script = Scripted {
                        qname: ALIAS.to_string(),
                        qtype,
                        records: Some(records),
                        ..w.honest()
                    };
                    let got = w.run(script, mode);
                    if got != honest && !is_rejected(&got) {
                        failures.push(format!(
                            "{denial:?} {mode:?} type {qtype} with {what}: {got}, \
                             want {honest} or a rejected outcome"
                        ));
                    }
                }
            }
            for qtype in [TYPE_A, TYPE_MX] {
                let steps = w.validate(w.honest(), mode, ALIAS, qtype).aliases.len();
                if steps != 1 {
                    failures.push(format!(
                        "{denial:?} {mode:?} type {qtype}: {steps} alias steps, want 1"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Answers the first DS query for child.test. from the authority and later
/// ones with the DS denial the child's own zone would give.
struct OnceDs {
    auth: Arc<Authority>,
    asked: AtomicUsize,
}

impl Resolver for OnceDs {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        let is_later_ds = name == "child.test."
            && qtype == TYPE_DS
            && self.asked.fetch_add(1, Ordering::SeqCst) > 0;
        let qtype = if is_later_ds { TYPE_MX } else { qtype };
        Box::pin(std::future::ready(Ok(self.auth.respond(name, qtype))))
    }
}

/// Go `TestDenialProof_ChildDoesNotDenyItsDS`: the NSEC / NSEC3 at a
/// zone's own apex (SOA bit set) says nothing about its DS, which is in
/// the parent (RFC 4035 §5.2, RFC 5155 §8.9).
#[test]
fn child_does_not_deny_its_ds() {
    let mut failures = Vec::new();
    for denial in DENIALS {
        let w = build_denial_zones(denial);
        for mode in MODES {
            // By signer, the one DS lookup is the answer itself.
            let asked = usize::from(mode == CutDiscovery::Signer);
            let resolver = OnceDs {
                auth: Arc::clone(&w.auth),
                asked: AtomicUsize::new(asked),
            };
            let got = outcome(&w.validate(resolver, mode, "child.test.", TYPE_DS));
            if !is_rejected(&got) {
                failures.push(format!("{denial:?} {mode:?}: {got}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
