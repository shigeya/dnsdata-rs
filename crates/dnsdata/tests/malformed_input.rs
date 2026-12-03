//! Malformed input to the readers: RDATA decoding, whole response
//! messages, and zone master-file text, each mutated from valid seeds
//! with a fixed-seed generator (no dependency, the same inputs on every
//! run).
//!
//! Properties: no reader panics on any input; what a reader accepts,
//! written out and read back, reads the same (RDATA and zone text).
//! Failures are collected, then reported together with the input that
//! caused them.

mod common;

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Once;

use common::{hex, read_testdata, to_hex};
use dnsdata::resolver::memory::Authority;
use dnsdata::resolver::message::to_response;
use dnsdata::types::{
    CLASS_IN, TYPE_A, TYPE_AAAA, TYPE_DNSKEY, TYPE_DS, TYPE_MX, TYPE_NS, TYPE_SOA, TYPE_TXT,
};
use dnsdata::wire::{Builder, parse_message, rdata_to_string};
use dnsdata::zone::{Registry, ResourceRecord, Zone};
use serde::Deserialize;

const SEED: u64 = 0x5eed_d15e_a5e5_0001;
const RDATA_MUTANTS_PER_SEED: usize = 600;
const MESSAGE_MUTANTS_PER_SEED: usize = 300;
const ZONE_MUTANTS_PER_SEED: usize = 150;
/// Kinds of failure whose first example is shown; the rest are counted.
const SHOWN: usize = 40;
const QR_AA: u16 = 0x8400;

/// A xorshift64* generator: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number in `0..n` (`n` > 0).
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).expect("fits")
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

thread_local! {
    /// Set while a reader runs under `catch`: the panic hook stays quiet
    /// and leaves the message here instead.
    static CATCHING: Cell<bool> = const { Cell::new(false) };
    static LAST_PANIC: Cell<Option<String>> = const { Cell::new(None) };
}

fn install_quiet_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if CATCHING.get() {
                let at = info
                    .location()
                    .map(|l| format!(" at {}:{}", l.file(), l.line()));
                LAST_PANIC.set(Some(format!(
                    "{}{}",
                    payload(info.payload()),
                    at.unwrap_or_default()
                )));
            } else {
                previous(info);
            }
        }));
    });
}

fn payload(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic".to_string())
}

/// Runs `f`; a panic becomes `Err(message and location)`.
fn catch<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    install_quiet_hook();
    CATCHING.set(true);
    let r = panic::catch_unwind(AssertUnwindSafe(f));
    CATCHING.set(false);
    r.map_err(|_| LAST_PANIC.take().unwrap_or_else(|| "panic".to_string()))
}

/// Failures of one property, grouped by their message.
#[derive(Default)]
struct Failures {
    count: usize,
    shown: Vec<String>,
    by_kind: HashMap<String, usize>,
}

impl Failures {
    /// Counts a failure; the first one of each kind is kept as its example.
    fn add(&mut self, kind: &str, detail: String) {
        self.count += 1;
        let n = self.by_kind.entry(kind.to_string()).or_default();
        *n += 1;
        if *n == 1 && self.shown.len() < SHOWN {
            self.shown.push(format!("[{kind}] {detail}"));
        }
    }

    fn report(&self, what: &str, inputs: usize) -> String {
        let mut out = format!("{what}: {} of {inputs} inputs\n", self.count);
        let mut kinds: Vec<_> = self.by_kind.iter().collect();
        kinds.sort();
        for (kind, n) in kinds {
            let _ = writeln!(out, "  {n:6}  {kind}");
        }
        for s in &self.shown {
            let _ = writeln!(out, "  e.g. {s}");
        }
        out
    }
}

/// The first line of a panic message, without the location, as its kind.
fn panic_kind(msg: &str) -> String {
    let first = msg.lines().next().unwrap_or_default();
    match first.rfind(" at ") {
        Some(i) => format!("{} ({})", &first[..i], &first[i + 4..]),
        None => first.to_string(),
    }
}

/// Byte mutations of `seed`: one to three of flip, interesting byte,
/// truncate, interesting u16, compression pointer, delete, duplicate.
fn mutate_bytes(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    const BYTES: [u8; 8] = [0x00, 0x01, 0x3f, 0x40, 0x7f, 0x80, 0xc0, 0xff];
    const WORDS: [u16; 6] = [0, 1, 0x00ff, 0x7fff, 0xc000, 0xffff];
    let mut b = seed.to_vec();
    for _ in 0..=rng.below(3) {
        if b.is_empty() {
            b.push(*rng.pick(&BYTES));
            continue;
        }
        let at = rng.below(b.len());
        match rng.below(7) {
            0 => b[at] ^= 1 << rng.below(8),
            1 => b[at] = *rng.pick(&BYTES),
            2 => b.truncate(at),
            3 => {
                let w = rng.pick(&WORDS).to_be_bytes();
                b.splice(at..(at + 2).min(b.len()), w);
            }
            4 => {
                let target = u8::try_from(rng.below(b.len().min(256))).expect("u8");
                b.splice(at..(at + 2).min(b.len()), [0xc0, target]);
            }
            5 => {
                let end = (at + 1 + rng.below(8)).min(b.len());
                b.drain(at..end);
            }
            _ => {
                let end = (at + 1 + rng.below(8)).min(b.len());
                let copy = b[at..end].to_vec();
                b.splice(at..at, copy);
            }
        }
    }
    b
}

/// Text mutations of `seed`: one to three of insert a token, delete a
/// range, truncate, duplicate a line, swap two lines.
fn mutate_text(rng: &mut Rng, seed: &str) -> String {
    let long_label = "a".repeat(64);
    let long_name = format!("{}.", vec!["b".repeat(63); 5].join("."));
    let tokens: Vec<&str> = vec![
        "(",
        ")",
        "\"",
        "\\",
        "\\0",
        "\\999",
        "\\256",
        "\\.",
        ";",
        "$ORIGIN",
        "$ORIGIN .",
        "$TTL",
        "$TTL 4294967296",
        "$INCLUDE x",
        "@",
        "*",
        ".",
        "..",
        " ",
        "\t",
        "\n",
        "65536",
        "-1",
        "TYPE65535",
        "TYPE0",
        "CLASS0",
        "CLASS65536",
        "\\# 3 00",
        "\\# 99999 00",
        "\\#",
        "IN",
        "RRSIG",
        "NSEC3",
        "DS",
        "0x",
        "=",
        "\u{e9}",
        &long_label,
        &long_name,
    ];
    let mut t = seed.to_string();
    for _ in 0..=rng.below(3) {
        let len = t.len();
        let at = if len == 0 {
            0
        } else {
            floor_char(&t, rng.below(len))
        };
        match rng.below(5) {
            0 | 1 => t.insert_str(at, rng.pick(&tokens)),
            2 => {
                let end = floor_char(&t, (at + 1 + rng.below(16)).min(len));
                t.replace_range(at..end, "");
            }
            3 => t.truncate(at),
            _ => {
                let mut lines: Vec<String> = t.lines().map(str::to_string).collect();
                if lines.is_empty() {
                    continue;
                }
                let (i, j) = (rng.below(lines.len()), rng.below(lines.len()));
                if rng.below(2) == 0 {
                    let dup = lines[i].clone();
                    lines.insert(j, dup);
                } else {
                    lines.swap(i, j);
                }
                t = lines.join("\n") + "\n";
            }
        }
    }
    t
}

/// The largest char boundary at or below `i`.
fn floor_char(s: &str, mut i: usize) -> usize {
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn registry() -> Registry {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    reg
}

#[derive(Deserialize)]
struct RdataVector {
    name: String,
    #[serde(rename = "type")]
    rr_type: u16,
    rdata: String,
}

#[derive(Deserialize)]
struct RdataVectors {
    vectors: Vec<RdataVector>,
}

/// The RDATA a presentation value encodes to with the record handlers.
fn encode(reg: &Registry, rr_type: u16, value: &str) -> Result<Vec<u8>, String> {
    let rr = ResourceRecord::new("x.", 300, CLASS_IN, rr_type, value);
    let mut b = Builder::new();
    rr.wire_body(reg, &mut b)
        .map_err(|e| format!("encode: {e}"))?;
    Ok(b.into_bytes().get(2..).unwrap_or_default().to_vec())
}

fn decode(rr_type: u16, rdata: &[u8]) -> Result<String, String> {
    rdata_to_string(rdata, rr_type, rdata, 0).map_err(|e| format!("decode: {e}"))
}

/// RDATA the reader accepts, written as presentation, read by the zone
/// handlers and written again, must reach a fixed point after one round:
/// decode → encode → decode → encode gives the same RDATA twice. (The
/// first encode may normalise, e.g. lower-case names of RFC 4034 §6.2
/// types.) `Ok(None)` when the reader or the handler rejects the input;
/// `Err` names the step that broke.
fn rdata_round_trip(reg: &Registry, rr_type: u16, rdata: &[u8]) -> Result<Option<()>, String> {
    let Ok(first) = decode(rr_type, rdata) else {
        return Ok(None);
    };
    let Ok(enc1) = encode(reg, rr_type, &first) else {
        return Ok(None);
    };
    let second = decode(rr_type, &enc1).map_err(|e| format!("{first:?} → {e}"))?;
    let enc2 =
        encode(reg, rr_type, &second).map_err(|e| format!("{first:?} → {second:?} → {e}"))?;
    if enc1 != enc2 {
        return Err(format!("{first:?} → {second:?}: not stable"));
    }
    Ok(Some(()))
}

/// Mutants of the shared round-trip vectors through every RDATA reader
/// and back through the zone handlers: (panics, round-trip drift, inputs).
fn run_rdata_mutants() -> (Failures, Failures, usize) {
    let doc: RdataVectors =
        serde_json::from_str(&read_testdata("rdata_roundtrip.json")).expect("vectors");
    let reg = registry();
    let mut rng = Rng(SEED);
    let (mut panics, mut drift, mut inputs) = (Failures::default(), Failures::default(), 0);
    for v in &doc.vectors {
        let seed = hex(&v.rdata);
        for _ in 0..RDATA_MUTANTS_PER_SEED {
            let m = mutate_bytes(&mut rng, &seed);
            inputs += 1;
            let what = format!("{} (type {}) rdata {}", v.name, v.rr_type, to_hex(&m));
            match catch(|| rdata_round_trip(&reg, v.rr_type, &m)) {
                Err(p) => panics.add(&panic_kind(&p), format!("{what}: {p}")),
                Ok(Err(e)) => {
                    let step = if e.ends_with("not stable") {
                        "not stable"
                    } else {
                        "unreadable"
                    };
                    drift.add(&format!("{} {step}", v.name), format!("{what}: {e}"));
                }
                Ok(Ok(_)) => {}
            }
        }
    }
    (panics, drift, inputs)
}

/// No RDATA reader panics on a mutant.
#[test]
fn rdata_mutants_do_not_panic() {
    let (panics, drift, inputs) = run_rdata_mutants();
    println!(
        "{}",
        drift.report("round-trip drift (not checked here)", inputs)
    );
    assert_eq!(panics.count, 0, "{}", panics.report("panics", inputs));
}

/// An RDATA the reader accepts reaches a fixed point after one round
/// trip. One kind fails today, in all three siblings unless noted: a
/// name with a label octet that presentation does not escape (white
/// space, `.`; in dnsdata-rs also every octet above 0x7f, which becomes
/// U+FFFD). (A DNSKEY / DS / NSEC3 whose key, digest or next hash is
/// empty no longer encodes to no RDATA: `wire_body` fails, so the round
/// trip stops there.) Ignored until that is decided; run it to list them.
#[test]
#[ignore = "round-trip drift of unescaped label octets; undecided"]
fn rdata_round_trip_is_stable() {
    let (_, drift, inputs) = run_rdata_mutants();
    let report = drift.report("round-trip drift", inputs);
    println!("{report}");
    assert_eq!(drift.count, 0, "{report}");
}

/// The label octets of an NS name that do not survive decode → encode:
/// for each octet, the RDATA `03 'a' <octet> 'b' 00` is decoded to
/// presentation and encoded again. Returns (octet, presentation, RDATA
/// after the round trip) for each octet whose RDATA changed.
fn label_octets_that_change(reg: &Registry) -> Vec<(u8, String, String)> {
    let mut changed = Vec::new();
    for octet in 0..=u8::MAX {
        let rdata = [3, b'a', octet, b'b', 0];
        let value = decode(TYPE_NS, &rdata).unwrap_or_else(|e| format!("<{e}>"));
        let back = encode(reg, TYPE_NS, &value).map_or_else(|e| format!("<{e}>"), |b| to_hex(&b));
        let same_but_case = back == to_hex(&rdata)
            || back == to_hex(&[3, b'a', octet.to_ascii_lowercase(), b'b', 0]);
        if !same_but_case {
            changed.push((octet, value, back));
        }
    }
    changed
}

/// RFC 1035 §5.1: a label octet that is special in master files (`.`,
/// space, `;`, `(`, `"`, `\`, …) or not printable is written escaped
/// (`\.`, `\032`), so the name reads back the same. dnsdata-go,
/// dnsdata-js and dnsdata-rs write the octet as it is (dnsdata-rs turns
/// a non-UTF-8 octet into U+FFFD), so such a name changes on a round
/// trip. Ignored until that is decided; run it to list the octets.
#[test]
#[ignore = "label octets are not escaped in presentation (all three siblings); undecided"]
fn label_octets_survive_a_round_trip() {
    let changed = label_octets_that_change(&registry());
    let list: Vec<String> = changed
        .iter()
        .map(|(o, v, b)| format!("{o:#04x} {v:?} → {b}"))
        .collect();
    println!(
        "{} of 256 label octets change:\n{}",
        changed.len(),
        list.join("\n")
    );
    assert!(
        changed.is_empty(),
        "{} of 256 label octets change",
        changed.len()
    );
}

/// The answers of the shared signed hierarchy as response messages.
fn message_seeds() -> Vec<(String, Vec<u8>)> {
    let zone = |file: &str| {
        let mut z = Zone::new();
        z.read_string_strict(&read_testdata(file), &registry())
            .expect(file);
        z
    };
    let a = Authority::builder()
        .zone(".", &zone("signed/root.zone"))
        .zone("test.", &zone("signed/test.zone"))
        .zone("example.test.", &zone("signed/example.test.zone"))
        .build()
        .expect("authority");
    let queries = [
        (".", TYPE_DNSKEY),
        ("test.", TYPE_DS),
        ("example.test.", TYPE_DNSKEY),
        ("example.test.", TYPE_SOA),
        ("www.example.test.", TYPE_A),
        ("www.example.test.", TYPE_TXT),
        ("www.example.test.", TYPE_MX),
        ("nope.example.test.", TYPE_A),
        ("x.wild.example.test.", TYPE_A),
        ("alias.example.test.", TYPE_AAAA),
        ("www.insecure.test.", TYPE_NS),
        ("key.example.test.", 65400),
    ];
    let reg = registry();
    queries
        .iter()
        .map(|&(q, t)| {
            let resp = a.respond(q, t);
            (format!("{q}/{t}"), message(&reg, q, t, &resp.records))
        })
        .collect()
}

/// A response to (`qname`, `qtype`) with `records` in the answer section.
fn message(reg: &Registry, qname: &str, qtype: u16, records: &[ResourceRecord]) -> Vec<u8> {
    let mut b = Builder::new();
    let count = u16::try_from(records.len()).expect("count");
    for v in [0x4242, QR_AA, 1, count, 0, 0] {
        b.append_u16(v);
    }
    ResourceRecord::new(qname, 0, CLASS_IN, qtype, "")
        .wire_header(&mut b)
        .expect("question");
    for r in records {
        r.wire_header(&mut b).expect("header");
        b.append_u32(r.ttl);
        r.wire_body(reg, &mut b).expect("body");
    }
    b.into_bytes()
}

/// Whole messages: `parse_message`, then each record's RDATA as
/// presentation, then `to_response`. No panic.
#[test]
fn message_mutants() {
    let mut rng = Rng(SEED ^ 0x6d65_7373_6167_6573);
    let (mut panics, mut inputs) = (Failures::default(), 0);
    for (name, seed) in message_seeds() {
        for _ in 0..MESSAGE_MUTANTS_PER_SEED {
            let m = mutate_bytes(&mut rng, &seed);
            inputs += 1;
            let read = || {
                if let Ok(raw) = parse_message(&m) {
                    for rr in raw
                        .answer
                        .iter()
                        .chain(&raw.authority)
                        .chain(&raw.additional)
                    {
                        let _ = rdata_to_string(&m, rr.rr_type, rr.rdata, rr.rdata_start);
                    }
                }
                let _ = to_response(&m);
            };
            if let Err(p) = catch(read) {
                panics.add(
                    &panic_kind(&p),
                    format!("{name} message {}: {p}", to_hex(&m)),
                );
            }
        }
    }
    let report = panics.report("panics", inputs);
    println!("{report}");
    assert_eq!(panics.count, 0, "{report}");
}

/// A zone that reads strictly, printed in canonical form and read back
/// strictly, must hold the same records. A record given twice is kept
/// twice by the reader and printed once (RFC 4034 §6.3), so the records
/// are compared as sets. `Err((kind, detail))` when a step fails or a
/// record is lost or gained.
fn zone_round_trip(reg: &Registry, z: &Zone) -> Result<(), (String, String)> {
    let text = z
        .print_canonical(0, reg)
        .map_err(|e| ("print".to_string(), e.to_string()))?;
    let mut again = Zone::new();
    again
        .read_string_strict(&text, reg)
        .map_err(|e| ("read back".to_string(), e.to_string()))?;
    let key = |r: &ResourceRecord| (r.label.to_ascii_lowercase(), r.rr_type, r.value.clone());
    let before: std::collections::HashSet<_> = z.all_records().map(key).collect();
    let after: std::collections::HashSet<_> = again.all_records().map(key).collect();
    if let Some((label, t, value)) = before.difference(&after).next() {
        return Err((
            format!("lost a type {t} record"),
            format!("lost {label} {t} {value:?}"),
        ));
    }
    if let Some((label, t, value)) = after.difference(&before).next() {
        return Err((
            format!("gained a type {t} record"),
            format!("gained {label} {t} {value:?}"),
        ));
    }
    Ok(())
}

/// Zone text: `read_string` and `read_string_strict` do not panic, and a
/// zone `read_string_strict` accepts prints and reads back to as many
/// records.
#[test]
fn zone_text_mutants() {
    let reg = registry();
    let seeds = [
        "signed/root.zone",
        "signed/test.zone",
        "signed/example.test.zone",
    ];
    let mut rng = Rng(SEED ^ 0x7a6f_6e65_7465_7874);
    let (mut panics, mut drift, mut inputs) = (Failures::default(), Failures::default(), 0);
    for file in seeds {
        let seed = read_testdata(file);
        for _ in 0..ZONE_MUTANTS_PER_SEED {
            let t = mutate_text(&mut rng, &seed);
            inputs += 1;
            let read = || {
                Zone::new().read_string(&t);
                let mut z = Zone::new();
                z.read_string_strict(&t, &reg)
                    .ok()
                    .map(|()| zone_round_trip(&reg, &z))
            };
            let short = |s: &str| s.chars().take(160).collect::<String>();
            match catch(read) {
                Err(p) => panics.add(
                    &panic_kind(&p),
                    format!("{file}: {p}; text starts {:?}", short(&t)),
                ),
                Ok(Some(Err((kind, e)))) => drift.add(&kind, format!("{file}: {e}")),
                Ok(_) => {}
            }
        }
    }
    let report = panics.report("panics", inputs) + &drift.report("round-trip drift", inputs);
    println!("{report}");
    assert_eq!(panics.count + drift.count, 0, "{report}");
}
