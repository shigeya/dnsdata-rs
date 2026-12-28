//! dnsdata-go `resolver/memory/wildcard_ds_test.go`.
//!
//! A DS RRset expanded from a wildcard needs the proof that every such
//! RRset does (RFC 4035 §5.3.3, §5.3.4): that the next closer name does not
//! exist.

use std::sync::Arc;

use super::denial_helpers::{DENIALS, Denial, MODES, Scripted, SignedTest};
use super::*;
use dnsdata::types::TYPE_DS;

const TLD_TEXT: &str = "$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.1
sub.w NS ns.test.
";

const CHILD_TEXT: &str = "$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
www A 192.0.2.7
";

/// `test.` does not have this one.
const ABSENT: &str = "y.w.test.";
/// Delegated without a DS.
const UNSIGNED: &str = "sub.w.test.";

/// The root, test. with a DS at *.w.test. for the keys of both children,
/// and the children.
fn build(denial: Denial) -> SignedTest {
    let opts = denial.options();
    let root_ksk = fixed_key(".", "root-ksk", FLAGS_KSK);
    let tld_ksk = fixed_key("test.", "test-ksk", FLAGS_KSK);
    let children = [UNSIGNED, ABSENT].map(|apex| {
        let key = fixed_key(apex, "wildcard-ds-child", FLAGS_KSK);
        let zone = read_zone(&format!("$ORIGIN {apex}\n{CHILD_TEXT}"));
        let ds_line = format!("*.w DS {}\n", ds(&key));
        (apex, sign(&zone, apex, &[key], &opts), ds_line)
    });
    let ds_lines: String = children.iter().map(|(_, _, line)| line.as_str()).collect();
    let root = read_zone(&format!(
        ". 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS {}
",
        ds(&tld_ksk)
    ));
    let root = sign(&root, ".", std::slice::from_ref(&root_ksk), &opts);
    let tld = read_zone(&format!("{TLD_TEXT}{ds_lines}"));
    let tld = sign(&tld, "test.", &[tld_ksk], &opts);
    let builder = Authority::builder().zone(".", &root).zone("test.", &tld);
    let auth = children
        .iter()
        .fold(builder, |b, (apex, zone, _)| b.zone(apex, zone))
        .build()
        .expect("authority");
    SignedTest {
        auth: Arc::new(auth),
        tld,
        root_ksk,
        sigs_per_rrset: 1,
    }
}

/// Go `TestWildcardDS`.
#[test]
fn a_ds_from_a_wildcard_needs_a_proof() {
    let missing = (Verdict::Bogus, Some(ReasonCode::WildcardProofMissing));
    let mut failures = Vec::new();
    for denial in DENIALS {
        let w = build(denial);
        let opt_out = denial == Denial::OptOut;
        let proven = if opt_out {
            // The span may hold an unsigned delegation (RFC 5155 §9.2).
            (Verdict::Insecure, Some(ReasonCode::OptOut))
        } else {
            (Verdict::Secure, None)
        };
        for (what, child, denials, want) in [
            ("proven", ABSENT, w.denials(), proven),
            ("without a proof", ABSENT, Vec::new(), missing),
            ("the name exists", UNSIGNED, w.denials(), missing),
        ] {
            let (rrset, sigs) = w.relabelled("*.w.test.", TYPE_DS, child);
            let records = [rrset, sigs, denials].concat();
            for mode in MODES {
                let resolver = Scripted {
                    qname: child.to_string(),
                    qtype: TYPE_DS,
                    records: Some(records.clone()),
                    ..w.honest()
                };
                let res = w.validate(resolver, mode, &format!("www.{child}"), TYPE_A);
                // Its unsigned delegation is in an Opt-Out span.
                let in_span = opt_out && child == UNSIGNED && res.verdict == Verdict::Insecure;
                let got = (res.verdict, res.reason_code);
                if got != want && !in_span {
                    failures.push(format!(
                        "{denial:?} {mode:?} {what}: {got:?}, want {want:?}"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
