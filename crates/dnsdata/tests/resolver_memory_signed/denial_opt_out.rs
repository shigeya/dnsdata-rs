//! dnsdata-go `resolver/memory/denial_proof_test.go`: what an Opt-Out
//! NSEC3 proves (RFC 5155 §6, §8.6, §8.9, §9.2).

use super::denial_helpers::*;
use super::*;

/// Go `TestDenialProof_OptOutNeedsClosestEncloser`: an Opt-Out NSEC3 shows
/// a possible unsigned delegation only at the next closer name of a
/// closest encloser that is itself proven. Names below a signed
/// delegation, or below a DNAME, are not made Insecure by a record of the
/// parent that happens to cover their hash. The answer is unsigned data;
/// every denial record of test. comes with the DS answers, with the
/// answer, or with both.
#[test]
fn needs_the_closest_encloser() {
    let w = build_denial_zones(Denial::OptOut);
    let all = w.denials();
    let mut failures = Vec::new();
    for qname in [
        "www.child.test.",
        "a.b.child.test.",
        "www.s.deep.test.",
        "www.d.test.",
    ] {
        let forged = vec![ResourceRecord::new(qname, 60, 1, TYPE_A, "203.0.113.66")];
        let with_all = [&forged[..], &all].concat();
        for (what, records, ds_records) in [
            ("with the DS answers", &forged, all.clone()),
            ("with the answer", &with_all, Vec::new()),
            ("with both", &with_all, all.clone()),
            ("without an answer", &all, all.clone()),
        ] {
            for mode in MODES {
                let script = Scripted {
                    qname: qname.to_string(),
                    records: Some(records.clone()),
                    ds_records: Some(ds_records.clone()),
                    ..w.honest()
                };
                let got = w.run(script, mode);
                if !is_rejected(&got) {
                    failures.push(format!("{mode:?} {qname} {what}: {got}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Go `TestDenialProof_NSEC3WithoutOptOutGoesFirst`: a zone changing its
/// NSEC3 parameters has two chains, and only one may have the Opt-Out
/// flag. The other proves that a name does not exist, whichever record
/// comes first.
#[test]
fn a_chain_without_opt_out_goes_first() {
    let salted = Nsec3Options {
        salt: vec![0xab],
        ..Nsec3Options::default()
    };
    let plain = build_denial_zones_with(&options(Some(salted)));
    let opt_out = build_denial_zones(Denial::OptOut);
    for records in [
        [opt_out.denials(), plain.denials()].concat(),
        [plain.denials(), opt_out.denials()].concat(),
    ] {
        for mode in MODES {
            // Without DS answers: a zone keeps the order its records came
            // in, and they would put the plain chain first.
            let script = Scripted {
                qname: "nope.test.".to_string(),
                records: Some(records.clone()),
                ds_records: Some(Vec::new()),
                ..plain.honest()
            };
            let first = &records[0].label;
            assert_eq!(
                plain.run(script, mode),
                "secure-nxdomain",
                "{mode:?}, {first} first"
            );
        }
    }
}

/// Go `TestDenialProof_OptOutSpanIsInsecure`: when the NSEC3 that covers
/// the next closer name has the Opt-Out flag, an unsigned delegation may
/// be there, so neither a wildcard answer nor a denial is Secure, also
/// when the DS answers do not carry the NSEC3.
#[test]
fn span_is_insecure() {
    let w = build_denial_zones(Denial::OptOut);
    // (qname, qtype, the type and owner of the wildcard RRset answered,
    // the name the verdict is decided at).
    let address = Some((TYPE_A, "*.w.test."));
    let alias = Some((TYPE_CNAME, "*.wc.test."));
    let cases = [
        ("u.w.test.", TYPE_A, address, "u.w.test."),
        ("a.u.w.test.", TYPE_A, address, "u.w.test."),
        ("q.w.test.", TYPE_A, address, "q.w.test."),
        ("q.wc.test.", TYPE_A, alias, "q.wc.test."),
        ("u.test.", TYPE_A, None, "u.test."),
        ("a.v.vent.test.", TYPE_A, None, "vent.test."),
        ("u.w.test.", TYPE_MX, None, "u.w.test."),
    ];
    let mut failures = Vec::new();
    for (qname, qtype, wildcard, at) in cases {
        let answer = wildcard.map_or_else(Vec::new, |(rr_type, owner)| {
            let (rrset, sigs) = w.relabelled(owner, rr_type, qname);
            [rrset, sigs].concat()
        });
        for mode in MODES {
            let script = Scripted {
                qtype,
                ds_records: Some(Vec::new()),
                ..w.scripted(qname, &answer)
            };
            let res = w.validate(script, mode, qname, qtype);
            let got = outcome(&res);
            if got != format!("insecure opt-out {at}") {
                failures.push(format!("{mode:?} {qname} {qtype}: {got}"));
            }
            if res.answer.is_some() || res.wildcard.is_some() || !res.aliases.is_empty() {
                failures.push(format!("{mode:?} {qname} {qtype}: an answer comes with it"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
