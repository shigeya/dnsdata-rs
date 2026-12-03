//! dnsdata-go's `cmd/dnsview/opkey_test.go`: `-opkey` from end to end,
//! against a hierarchy signed at test time, since the shared vectors in
//! `testdata/signed/` carry no TLSA RRset. Go draws fresh keys; the keys
//! here are fixed. The owner names are given in full: dnsview composes no
//! names. Nothing leaves the host.

use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use dnsdata::dnssec::signer::{self, DIGEST_SHA256, FLAGS_KSK, Key, Options};
use dnsdata::dnssec::write_anchors;
use dnsdata::resolver::Response;
use dnsdata::resolver::memory::Authority;
use dnsdata::verifier::{Resolver, ResolverFn};
use dnsdata::wire::Builder;
use dnsdata::zone::{OPKEY_MATCHING_SHA256, Opkey, Registry, ResourceRecord, Zone};
use dnsview::{EXIT_OK, EXIT_QUERY_ERROR, Env, ResolverFactory, run};
use serde_json::{Map, Value};

const OPKEY_OWNER: &str = "_issuer-key._op.example.test.";
const BAD_OWNER: &str = "_bad._op.example.test.";

/// 2026-01-01, 2027-01-01 and 2026-07-01 (UTC), Unix seconds: the
/// signatures' window and the clock of the runs (Go `opkeyFrom`, one
/// year later, and six months later).
const OPKEY_FROM: i64 = 1_767_225_600;
const OPKEY_UNTIL: i64 = 1_798_761_600;
const RUN_AT: i64 = 1_782_864_000;

/// The DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410 §4),
/// followed by the 32-octet public key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The base64 of 32 octets of 0x01, 0x02, 0x03 and 0x07 (valid P-256
/// scalars and an Ed25519 seed): ten groups of three octets, then two.
const OCTETS_01: (&str, &str) = ("AQEB", "AQE=");
const OCTETS_02: (&str, &str) = ("AgIC", "AgI=");
const OCTETS_03: (&str, &str) = ("AwMD", "AwM=");
const OCTETS_07: (&str, &str) = ("BwcH", "Bwc=");

fn bind_private(algorithm: &str, (group, tail): (&str, &str)) -> String {
    format!(
        "Private-key-format: v1.3\nAlgorithm: {algorithm}\nPrivateKey: {}{tail}\n",
        group.repeat(10)
    )
}

fn ksk(owner: &str, octets: (&str, &str)) -> Key {
    let text = bind_private("13 (ECDSAP256SHA256)", octets);
    signer::parse_bind_private(owner, FLAGS_KSK, text.as_bytes()).expect("KSK")
}

fn registry() -> Registry {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    reg
}

fn sign_text(apex: &str, text: &str, key: &Key) -> Zone {
    let mut z = Zone::new();
    z.read_string_strict(text, &registry())
        .unwrap_or_else(|e| panic!("{apex}: {e}"));
    signer::sign_zone(
        &z,
        apex,
        std::slice::from_ref(key),
        &Options::new(OPKEY_FROM, OPKEY_UNTIL),
    )
    .unwrap_or_else(|e| panic!("sign {apex}: {e}"))
}

struct Fixture {
    auth: Rc<Authority>,
    anchors: PathBuf,
    /// The presentation form of the usable record.
    usable: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.anchors);
    }
}

/// Go `newOPKEYFixture`: "." → "test." → "example.test." signed, with a
/// TLSA RRset at OPKEY_OWNER holding one usable and one unusable OPKEY
/// record, and a TLSA RRset at BAD_OWNER whose RDATA is too short to be
/// TLSA. `tag` names the anchors file of the test.
fn fixture(tag: &str) -> Fixture {
    let issuer = signer::parse_bind_private(
        "issuer.",
        0,
        bind_private("15 (ED25519)", OCTETS_07).as_bytes(),
    )
    .expect("issuer key");
    let spki = [&ED25519_SPKI_PREFIX[..], issuer.public_key()].concat();
    let usable = Opkey::for_spki(OPKEY_MATCHING_SHA256, &spki)
        .expect("OPKEY")
        .to_string();

    let (root_key, tld_key, leaf_key) = (
        ksk(".", OCTETS_01),
        ksk("test.", OCTETS_02),
        ksk("example.test.", OCTETS_03),
    );
    let ds = |k: &Key| k.ds(DIGEST_SHA256).expect("DS");
    let root = sign_text(
        ".",
        &format!(
            ". 86400 NS a.root.test.\ntest. 86400 NS ns.test.\ntest. 86400 DS {}\n",
            ds(&tld_key)
        ),
        &root_key,
    );
    let tld = sign_text(
        "test.",
        &format!(
            "test. 3600 NS ns.test.\nexample.test. 3600 NS ns.example.test.\nexample.test. 3600 DS {}\n",
            ds(&leaf_key)
        ),
        &tld_key,
    );
    let leaf = sign_text(
        "example.test.",
        &[
            "example.test. 3600 NS ns.example.test.".to_string(),
            "www.example.test. 3600 A 192.0.2.10".to_string(),
            format!("{OPKEY_OWNER} 3600 TLSA {usable}"),
            format!("{OPKEY_OWNER} 3600 TLSA 0 0 0 aabb"),
            format!(r"{BAD_OWNER} 3600 TLSA \# 2 0301"),
            String::new(),
        ]
        .join("\n"),
        &leaf_key,
    );
    let auth = Authority::builder()
        .zone(".", &root)
        .zone("test.", &tld)
        .zone("example.test.", &leaf)
        .build()
        .expect("authority");

    let anchors = std::env::temp_dir().join(format!(
        "dnsview-opkey-{}-{tag}-anchors.json",
        std::process::id()
    ));
    let json = write_anchors(&signer::root_anchors(&[root_key]).expect("anchors")).expect("json");
    std::fs::write(&anchors, json).expect("write anchors");
    Fixture {
        auth: Rc::new(auth),
        anchors,
        usable,
    }
}

/// Go `withOctets`: the authority's records with their RDATA octets, as
/// the network clients' records have (dnsview's verifier has no zone
/// handlers, so a TLSA record without octets would not encode).
fn with_octets(auth: Rc<Authority>) -> Box<dyn Resolver> {
    let reg = Rc::new(registry());
    Box::new(ResolverFn(move |name: String, qtype: u16| {
        let (auth, reg) = (Rc::clone(&auth), Rc::clone(&reg));
        async move {
            let resp = auth.query(&name, qtype).await?;
            let records = resp
                .records
                .iter()
                .map(|rr| {
                    let mut b = Builder::new();
                    rr.wire_body(&reg, &mut b).expect("encode");
                    ResourceRecord::with_rdata(
                        rr.label.clone(),
                        rr.ttl,
                        rr.class,
                        rr.rr_type,
                        rr.value.clone(),
                        &b.into_bytes()[2..],
                    )
                    .expect("record with RDATA")
                })
                .collect();
            Ok(Response { records, ..resp })
        }
    }))
}

struct Out {
    code: u8,
    stdout: String,
    stderr: String,
}

impl Fixture {
    async fn run(&self, args: &[&str]) -> Out {
        let base = [
            "-server",
            "192.0.2.53",
            "-anchors",
            self.anchors.to_str().unwrap(),
        ];
        let args: Vec<String> = base.iter().chain(args).map(|s| s.to_string()).collect();
        let auth = Rc::clone(&self.auth);
        let factory: ResolverFactory = Box::new(move |_, _| with_octets(Rc::clone(&auth)));
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = run(
            &args,
            Env {
                stdout: &mut stdout,
                stderr: &mut stderr,
                now: Arc::new(|| RUN_AT),
                new_resolver: factory,
            },
        )
        .await;
        Out {
            code,
            stdout: String::from_utf8(stdout).expect("utf-8 stdout"),
            stderr: String::from_utf8(stderr).expect("utf-8 stderr"),
        }
    }
}

fn line(out: &str) -> Map<String, Value> {
    match serde_json::from_str(out.trim_end()) {
        Ok(Value::Object(m)) => m,
        other => panic!("line {out:?}: {other:?}"),
    }
}

#[tokio::test]
async fn opkey_reads_the_tlsa_answer() {
    let fx = fixture("reads");
    let out = fx.run(&["-opkey", OPKEY_OWNER]).await;
    assert_eq!(
        out.code, EXIT_OK,
        "stderr {} stdout {}",
        out.stderr, out.stdout
    );
    let l = line(&out.stdout);
    assert_eq!(l["query"]["type"], "TLSA", "the -opkey default");
    assert_eq!(l["result"]["verdict"], "secure");
    let view = &l["opkey"];
    assert!(view.get("error").is_none(), "{view}");
    let records = view["records"].as_array().expect("records");
    assert_eq!(records.len(), 2, "{view}");
    let by_value = |v: &str| {
        records
            .iter()
            .find(|r| r["value"] == v)
            .unwrap_or_else(|| panic!("no record {v} in {view}"))
    };
    let usable = by_value(&fx.usable);
    assert_eq!(usable["usable"], true);
    assert!(usable.get("reason").is_none(), "{usable}");
    let unusable = by_value("0 0 0 aabb");
    assert_eq!(unusable["usable"], false);
    assert_eq!(unusable["reason"], "OPKEY usage 0 (want 3)");
}

#[tokio::test]
async fn opkey_malformed_record_fails_the_rrset() {
    let fx = fixture("malformed");
    let out = fx.run(&["-opkey", BAD_OWNER]).await;
    assert_eq!(out.code, EXIT_QUERY_ERROR, "stderr {}", out.stderr);
    let l = line(&out.stdout);
    let view = &l["opkey"];
    let error = view["error"].as_str().unwrap_or("");
    assert!(error.contains("length 2"), "{view}");
    let records = view.get("records").and_then(Value::as_array);
    assert!(records.is_none_or(Vec::is_empty), "{view}");
}

/// Without -opkey, and for answers of other types under it, the line is
/// exactly as before: no "opkey" member.
#[tokio::test]
async fn opkey_absent_unless_asked() {
    let fx = fixture("absent");
    for (name, args) in [
        ("TLSA without -opkey", &["-type", "TLSA", OPKEY_OWNER][..]),
        (
            "A with -opkey",
            &["-opkey", "-type", "A", "www.example.test."][..],
        ),
    ] {
        let out = fx.run(args).await;
        assert_eq!(out.code, EXIT_OK, "{name}: stderr {}", out.stderr);
        let l = line(&out.stdout);
        assert!(!l.contains_key("opkey"), "{name}: {l:?}");
        assert_eq!(l.len(), 3, "{name}: query, server, result: {l:?}");
        assert_eq!(l["result"]["verdict"], "secure", "{name}");
    }
}
