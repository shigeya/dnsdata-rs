//! dnsdata-go `resolver/memory/denial_proof_test.go`
//! (`TestDenialProof_ExpandedNSECDeniesNothing`): an NSEC relabelled from
//! a wildcard's own name verifies like any wildcard expansion, but it says
//! nothing about the name it was put at (RFC 4035 §5.3.4, §5.4).

use super::denial_helpers::*;
use super::*;

/// Used at or around www.w.test., which exists, it must not prove NODATA,
/// NXDOMAIN or a wildcard answer.
#[test]
fn denies_nothing() {
    let w = build_denial_zones(Denial::Nsec);
    let signed = |rr_type: u16, name: &str| {
        let (rrset, sigs) = w.relabelled("*.w.test.", rr_type, name);
        [rrset, sigs].concat()
    };
    let covering = signed(TYPE_NSEC, "v.w.test.");
    let wild = [signed(TYPE_A, "www.w.test."), covering.clone()].concat();
    let with_all = [wild.clone(), w.denials()].concat();
    let mut failures = Vec::new();
    for (what, qtype, records) in [
        ("NODATA", TYPE_MX, signed(TYPE_NSEC, "www.w.test.")),
        ("NXDOMAIN", TYPE_A, covering),
        ("wildcard answer", TYPE_A, wild),
        ("wildcard answer and every denial", TYPE_A, with_all),
    ] {
        for mode in MODES {
            let script = Scripted {
                qname: "www.w.test.".to_string(),
                qtype,
                records: Some(records.clone()),
                ds_records: Some(Vec::new()),
                ..w.honest()
            };
            let got = w.run(script, mode);
            if !is_rejected(&got) {
                failures.push(format!("{mode:?} {what}: {got}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
