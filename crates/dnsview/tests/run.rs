//! dnsdata-go's `cmd/dnsview/run_test.go`, and the parts of its
//! `opkey_test.go` that need no signed TLSA RRset (the rest, signed at
//! test time, is in `opkey.rs`). The shared signed vectors are served
//! from memory, or over loopback UDP through the real transport. Nothing
//! leaves the host.

#[path = "../../dnsdata-net/tests/common/mod.rs"]
mod common;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use dnsdata::resolver::Error as ResolverError;
use dnsdata::resolver::memory::Authority;
use dnsdata::types::TYPE_DS;
use dnsdata::verifier::{CutDiscovery, QueryFuture, Resolver, ResolverFn, Verifier};
use dnsview::{
    Config, EXIT_OK, EXIT_QUERY_ERROR, EXIT_USAGE, Env, ResolverFactory, Transport, auth_resolver,
    net_resolver, run, type_name,
};
use serde_json::{Map, Value};

const ANCHORS_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/signed/root-anchors.json"
);
const ROOT_ZONE_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/signed/root.zone"
);
const VECTOR_CLOCK: &str = "2026-06-01T00:00:00Z";

struct Out {
    code: u8,
    stdout: String,
    stderr: String,
}

async fn run_with(factory: ResolverFactory, now: i64, args: &[&str]) -> Out {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = run(
        &args,
        Env {
            stdout: &mut stdout,
            stderr: &mut stderr,
            now: Arc::new(move || now),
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

fn vector_clock() -> i64 {
    common::unix_seconds(VECTOR_CLOCK)
}

/// One in-memory authority shared by the verifiers of a run.
struct Shared(Rc<Authority>);

impl Resolver for Shared {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        self.0.query(name, qtype)
    }
}

/// The shared signed zones as the transport, answered from memory.
fn memory() -> ResolverFactory {
    let a = Rc::new(common::authority());
    Box::new(move |_, _| Box::new(Shared(Rc::clone(&a))))
}

/// A transport whose every query fails with "unreachable".
fn unreachable() -> ResolverFactory {
    Box::new(|_, _| {
        Box::new(ResolverFn(|_: String, _: u16| async {
            Err(ResolverError::Transport("unreachable".to_string()))
        }))
    })
}

/// A transport that records the configuration it was made with, then
/// fails like [`unreachable`].
fn recording(seen: Rc<RefCell<Option<Config>>>) -> ResolverFactory {
    let inner = unreachable();
    Box::new(move |cfg, deadline| {
        *seen.borrow_mut() = Some(cfg.clone());
        inner(cfg, deadline)
    })
}

fn lines(out: &str) -> Vec<Map<String, Value>> {
    out.lines()
        .map(|s| match serde_json::from_str(s) {
            Ok(Value::Object(m)) => m,
            other => panic!("line {s:?}: {other:?}"),
        })
        .collect()
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn verdict(line: &Map<String, Value>) -> &str {
    str_of(&line["result"], "verdict")
}

/// The fields each verdict is defined to carry.
fn check_verdict_fields(r: &Value) {
    let has = |k: &str| r.get(k).is_some_and(|v| !v.is_null());
    let answer_records = r
        .get("answer")
        .and_then(|a| a.get("records"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    match str_of(r, "verdict") {
        "secure" => assert!(answer_records > 0, "secure without answer: {r}"),
        "secure-nodata" | "secure-nxdomain" => {
            assert!(has("negativeReason") && !has("answer"), "{r}");
        }
        "insecure" => assert!(has("insecureAt") && !has("answer"), "{r}"),
        "bogus" => assert!(
            has("bogusAt") && has("bogusReason") && !has("answer"),
            "{r}"
        ),
        _ => {}
    }
    // A bogus root DNSKEY RRset (signature out of its window) fails
    // before the first step is recorded.
    if str_of(r, "verdict") != "bogus" {
        assert!(
            r["chain"].as_array().is_some_and(|c| !c.is_empty()),
            "empty chain: {r}"
        );
    }
}

#[tokio::test]
async fn signed_vectors_over_udp() {
    let server = common::start_authority_server().await;
    for c in common::cases() {
        // Lower case on purpose: types are matched in any case.
        let typ = type_name(c.qtype).to_lowercase();
        let args = [
            "-server",
            &server.addr,
            "-anchors",
            ANCHORS_FILE,
            "-type",
            &typ,
            &c.qname,
        ];
        // The command's own factory: without -transport, plain DNS.
        let out = run_with(
            Box::new(net_resolver),
            common::unix_seconds(&c.clock),
            &args,
        )
        .await;
        let label = format!("{} {} at {}", c.qname, c.qtype, c.clock);
        assert_eq!(out.code, EXIT_OK, "{label}: stderr {}", out.stderr);
        let lines = lines(&out.stdout);
        assert_eq!(lines.len(), 1, "{label}");
        let l = &lines[0];
        assert_eq!(str_of(&l["query"], "name"), c.qname, "{label}");
        assert_eq!(str_of(&l["query"], "type"), type_name(c.qtype), "{label}");
        assert_eq!(l["server"], server.addr.as_str(), "{label}");
        assert!(!l.contains_key("error"), "{label}: {:?}", l.get("error"));
        assert_eq!(verdict(l), c.verdict, "{label}: {}", l["result"]);
        if let Some(code) = &c.reason_code {
            assert_eq!(str_of(&l["result"], "reasonCode"), code, "{label}");
        }
        check_verdict_fields(&l["result"]);
    }
}

/// The result is the verifier's result serialised as is, under "result".
#[tokio::test]
async fn the_result_is_the_verifier_result_as_is() {
    let now = vector_clock();
    let out = run_with(
        memory(),
        now,
        &[
            "-server",
            "192.0.2.53",
            "-anchors",
            ANCHORS_FILE,
            "www.example.test.",
        ],
    )
    .await;
    let anchors = dnsview::load_anchors(ANCHORS_FILE).expect("anchors");
    let v = Verifier::builder()
        .resolver(common::authority())
        .trust_anchors(anchors)
        .clock(move || now)
        .build()
        .expect("verifier");
    let res = v.validate("www.example.test.", 1).await.expect("validate");
    let want = serde_json::to_string(&res).expect("json");
    let top = &lines(&out.stdout)[0];
    let mut keys: Vec<&str> = top.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["query", "result", "server"]);
    assert!(
        out.stdout.contains(&format!(",\"result\":{want}}}")),
        "result\n{}\nwant\n{want}",
        out.stdout
    );
}

async fn line_of(name: &str, typ: &str) -> Map<String, Value> {
    let out = run_with(
        memory(),
        vector_clock(),
        &[
            "-server",
            "192.0.2.53",
            "-anchors",
            ANCHORS_FILE,
            "-type",
            typ,
            name,
        ],
    )
    .await;
    assert_eq!(out.code, EXIT_OK, "{name}: stderr {}", out.stderr);
    lines(&out.stdout).remove(0)
}

/// NAME goes to the verifier as typed: any spelling gives the verdict
/// and the result of the canonical name; query.name echoes the spelling.
#[tokio::test]
async fn name_spellings() {
    let cases: [(&str, &str, &str, &[&str]); 8] = [
        ("test.", "SOA", "secure", &["test", "Test.", "TEST"]),
        (
            "www.example.test.",
            "A",
            "secure",
            &["www.example.test", "WWW.Example.TEST.", "Www.Example.Test"],
        ),
        (
            "example.test.",
            "SOA",
            "secure",
            &["example.test", "Example.Test.", "EXAMPLE.TEST"],
        ),
        (
            "nope.example.test.",
            "A",
            "secure-nxdomain",
            &["nope.example.test", "NOPE.example.test."],
        ),
        (
            "www.example.test.",
            "MX",
            "secure-nodata",
            &["WWW.EXAMPLE.TEST"],
        ),
        (
            "x.wild.example.test.",
            "A",
            "secure",
            &["X.Wild.Example.Test"],
        ),
        (
            "alias.example.test.",
            "A",
            "secure",
            &["Alias.Example.Test"],
        ),
        (
            "www.insecure.test.",
            "A",
            "insecure",
            &["WWW.Insecure.Test"],
        ),
    ];
    for (canonical, typ, want, spellings) in cases {
        let base = line_of(canonical, typ).await;
        for s in spellings {
            let l = line_of(s, typ).await;
            assert_eq!(verdict(&l), want, "{s}/{typ}");
            assert_eq!(str_of(&l["query"], "name"), *s, "{s}/{typ}");
            assert_eq!(
                l["result"], base["result"],
                "{s}/{typ} differs from {canonical}"
            );
        }
    }
}

#[tokio::test]
async fn one_line_per_name_and_type() {
    let out = run_with(
        memory(),
        vector_clock(),
        &[
            "-server",
            "192.0.2.53:5353",
            "-anchors",
            ANCHORS_FILE,
            "-type",
            "A, mx",
            "www.example.test.",
            "nope.example.test.",
        ],
    )
    .await;
    assert_eq!(out.code, EXIT_OK, "stderr {}", out.stderr);
    let want = [
        ("www.example.test.", "A", "secure"),
        ("www.example.test.", "MX", "secure-nodata"),
        ("nope.example.test.", "A", "secure-nxdomain"),
        ("nope.example.test.", "MX", "secure-nxdomain"),
    ];
    let lines = lines(&out.stdout);
    assert_eq!(lines.len(), want.len());
    for (l, (name, typ, v)) in lines.iter().zip(want) {
        assert_eq!(
            (
                str_of(&l["query"], "name"),
                str_of(&l["query"], "type"),
                verdict(l)
            ),
            (name, typ, v)
        );
        assert_eq!(l["server"], "192.0.2.53:5353");
    }
}

/// Without -anchors the built-in IANA anchors are used, which do not
/// match the private root.
#[tokio::test]
async fn builtin_anchors_by_default() {
    let out = run_with(
        memory(),
        vector_clock(),
        &["-server", "192.0.2.53", "www.example.test."],
    )
    .await;
    assert_ne!(verdict(&lines(&out.stdout)[0]), "secure");
}

#[tokio::test]
async fn a_resolver_error_is_reported_per_line() {
    let out = run_with(
        unreachable(),
        vector_clock(),
        &["-server", "192.0.2.53", "a.test.", "b.test."],
    )
    .await;
    assert_eq!(out.code, EXIT_QUERY_ERROR);
    let lines = lines(&out.stdout);
    assert_eq!(lines.len(), 2);
    for l in &lines {
        let error = l.get("error").and_then(Value::as_str).unwrap_or("");
        assert!(error.contains("unreachable"), "{l:?}");
        if !l["result"].is_null() {
            assert_eq!(verdict(l), "indeterminate");
        }
    }
}

/// The deadline of `-timeout` bounds the whole validation: a server that
/// never answers ends the line with an error long before the client's
/// own retransmissions (3 × 2 s) would give up.
#[tokio::test]
async fn the_timeout_bounds_each_validation() {
    let silent = common::start_udp_server(|_, _| Vec::new()).await;
    let started = std::time::Instant::now();
    let out = run_with(
        Box::new(auth_resolver),
        vector_clock(),
        &["-server", &silent.addr, "-timeout", "300ms", "x.test."],
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(out.code, EXIT_QUERY_ERROR, "stderr {}", out.stderr);
    assert!(
        lines(&out.stdout)[0].contains_key("error"),
        "{}",
        out.stdout
    );
}

#[tokio::test]
async fn the_config_reaches_the_resolver() {
    let got: Rc<RefCell<Option<Config>>> = Rc::default();
    run_with(
        recording(Rc::clone(&got)),
        vector_clock(),
        &[
            "-server",
            "2001:db8::53",
            "-cd",
            "-timeout",
            "3s",
            "x.test.",
        ],
    )
    .await;
    let cfg = got.borrow_mut().take().expect("resolver made");
    assert_eq!(cfg.transport, Transport::Udp);
    assert_eq!(cfg.server, "[2001:db8::53]:53");
    assert!(cfg.cd);
    assert_eq!(cfg.timeout, Duration::from_secs(3));
    assert_eq!(cfg.queries.len(), 1);
    assert_eq!(cfg.queries[0].type_name, "A");
    assert_eq!(cfg.cut_discovery, CutDiscovery::Label);
}

/// Watches for the DS query at `www.example.test.`.
struct DsWatch(Rc<Authority>, Rc<Cell<bool>>);

impl Resolver for DsWatch {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        if qtype == TYPE_DS && name == "www.example.test." {
            self.1.set(true);
        }
        self.0.query(name, qtype)
    }
}

/// With -cut-discovery signer the DS is asked for at the zone cuts only:
/// not at www.example.test., which the label walk asks for. The verdict is
/// the same.
#[tokio::test]
async fn cut_discovery_reaches_the_verifier() {
    for (mode, want_www_ds) in [("label", true), ("signer", false)] {
        let a = Rc::new(common::authority());
        let asked = Rc::new(Cell::new(false));
        let seen = Rc::clone(&asked);
        let factory: ResolverFactory =
            Box::new(move |_, _| Box::new(DsWatch(Rc::clone(&a), Rc::clone(&seen))));
        let out = run_with(
            factory,
            vector_clock(),
            &[
                "-server",
                "192.0.2.53",
                "-anchors",
                ANCHORS_FILE,
                "-cut-discovery",
                mode,
                "www.example.test.",
            ],
        )
        .await;
        assert_eq!(out.code, EXIT_OK, "{mode}: {}", out.stderr);
        assert_eq!(
            lines(&out.stdout)[0]["result"]["verdict"],
            "secure",
            "{mode}"
        );
        assert_eq!(asked.get(), want_www_ds, "{mode}");
    }
}

/// Each transport normalises -server in its own way, and the line's
/// "server" is the normalised form.
#[tokio::test]
async fn the_transport_and_its_server_reach_the_resolver() {
    let cases = [
        ("udp", "192.0.2.53", Transport::Udp, "192.0.2.53:53"),
        ("dot", "dns.example", Transport::Dot, "dns.example:853"),
        ("dot", "2001:db8::53", Transport::Dot, "[2001:db8::53]:853"),
        ("dot", "192.0.2.53:8853", Transport::Dot, "192.0.2.53:8853"),
        (
            "doh",
            "https://dns.example/dns-query",
            Transport::Doh,
            "https://dns.example/dns-query",
        ),
    ];
    for (flag, server, transport, normalised) in cases {
        let got: Rc<RefCell<Option<Config>>> = Rc::default();
        let out = run_with(
            recording(Rc::clone(&got)),
            vector_clock(),
            &["-transport", flag, "-server", server, "x.test."],
        )
        .await;
        let cfg = got.borrow_mut().take().expect("resolver made");
        assert_eq!(cfg.transport, transport, "{flag} {server}");
        assert_eq!(cfg.server, normalised, "{flag} {server}");
        let lines = lines(&out.stdout);
        assert_eq!(lines[0]["server"], normalised, "{flag} {server}");
    }
}

#[tokio::test]
async fn usage_errors() {
    let missing = std::env::temp_dir().join("dnsview-no-such-anchors.json");
    let missing = missing.to_str().expect("path");
    let cases: [(&str, &[&str]); 13] = [
        ("no server", &["x.test."]),
        ("no name", &["-server", "192.0.2.53"]),
        (
            "unknown type",
            &["-server", "192.0.2.53", "-type", "NOSUCHTYPE", "x.test."],
        ),
        (
            "type not in ASCII",
            &["-server", "192.0.2.53", "-type", "\u{17f}oa", "x.test."],
        ),
        (
            "zero timeout",
            &["-server", "192.0.2.53", "-timeout", "0s", "x.test."],
        ),
        (
            "negative timeout",
            &["-server", "192.0.2.53", "-timeout", "-1s", "x.test."],
        ),
        (
            "missing anchors",
            &["-server", "192.0.2.53", "-anchors", missing, "x.test."],
        ),
        (
            "bad anchors",
            &[
                "-server",
                "192.0.2.53",
                "-anchors",
                ROOT_ZONE_FILE,
                "x.test.",
            ],
        ),
        ("unknown flag", &["-bogus"]),
        (
            "bad cut discovery",
            &["-server", "192.0.2.53", "-cut-discovery", "zone", "x.test."],
        ),
        (
            "unknown transport",
            &["-server", "192.0.2.53", "-transport", "tcp", "x.test."],
        ),
        (
            "doh without a URL",
            &["-server", "192.0.2.53", "-transport", "doh", "x.test."],
        ),
        (
            "doh over http",
            &[
                "-server",
                "http://192.0.2.53/dns-query",
                "-transport",
                "doh",
                "x.test.",
            ],
        ),
    ];
    for (name, args) in cases {
        let out = run_with(unreachable(), vector_clock(), args).await;
        assert_eq!(out.code, EXIT_USAGE, "{name}");
        assert_eq!(out.stdout, "", "{name}");
        assert!(
            out.stderr.contains("usage: dnsview"),
            "{name}: {}",
            out.stderr
        );
    }
}

#[tokio::test]
async fn help() {
    let out = run_with(unreachable(), vector_clock(), &["-h"]).await;
    assert_eq!(out.code, EXIT_OK);
    assert_eq!(out.stdout, "");
    assert!(out.stderr.contains("-server"), "{}", out.stderr);
}

/// There is no OPKEY type (withdrawn in -01): "-type OPKEY" is an
/// unknown type; -opkey reads the TLSA form.
#[tokio::test]
async fn the_opkey_type_is_unknown() {
    let out = run_with(
        unreachable(),
        vector_clock(),
        &["-server", "192.0.2.53", "-type", "OPKEY", "x.test."],
    )
    .await;
    assert_eq!(out.code, EXIT_USAGE);
    assert_eq!(out.stdout, "");
    assert!(out.stderr.contains("unknown rr type"), "{}", out.stderr);
    assert!(!out.stderr.contains("allocated"), "{}", out.stderr);
}

/// For answers of other types under -opkey the line is as without it:
/// no "opkey" member.
#[tokio::test]
async fn no_opkey_member_for_other_types() {
    let out = run_with(
        memory(),
        vector_clock(),
        &[
            "-server",
            "192.0.2.53",
            "-anchors",
            ANCHORS_FILE,
            "-opkey",
            "-type",
            "A",
            "www.example.test.",
        ],
    )
    .await;
    assert_eq!(out.code, EXIT_OK, "stderr {}", out.stderr);
    let l = &lines(&out.stdout)[0];
    assert_eq!(verdict(l), "secure");
    assert!(!l.contains_key("opkey"), "{l:?}");
    assert_eq!(l.len(), 3);
}

/// Under -opkey, -type defaults to TLSA.
#[tokio::test]
async fn opkey_defaults_the_type_to_tlsa() {
    let got: Rc<RefCell<Option<Config>>> = Rc::default();
    run_with(
        recording(Rc::clone(&got)),
        vector_clock(),
        &["-server", "192.0.2.53", "-opkey", "_k._op.x.test."],
    )
    .await;
    let cfg = got.borrow_mut().take().expect("resolver made");
    assert!(cfg.opkey);
    assert_eq!(cfg.queries[0].type_name, "TLSA");
}
