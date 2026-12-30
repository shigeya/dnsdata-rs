# dnsdata-rs — Design

## 1. Overview

DNS wire format, zone data, DNSSEC primitives and a chain-of-trust
validator in Rust, for native programs and for the browser
(`wasm32-unknown-unknown`).

Lineage:

```
wide-cpp-lib (C++) → dnsdata-js (TypeScript) ⇄ dnsdata-go (Go)
                                                  ⇅
                                             dnsdata-rs (Rust)   ← here
```

The Rust code is ported from [`dnsdata-go`](https://github.com/shigeya/dnsdata-go);
the three implementations are maintained side by side. They share their test
vectors (`testdata/`, a byte-identical copy of dnsdata-go's) and aim for the
same results: the same verdicts, the same `Result` JSON, the same reason
codes, presentation strings and wire output. Names, errors and concurrency
follow Rust idioms; §4 maps each clause of the shared contract to them.

- `dnsdata` is pure Rust by default: DNS and DNSSEC are implemented here (no
  hickory, no `domain`).
- Crypto: RustCrypto (`rsa`, `p256`, `p384`, `ed25519-dalek`, `sha1`,
  `sha2`) with default features off, so no random source is pulled in. ring
  for P-256 is opt-in (`p256-ring`, below).
- Primary consumer of the contract:
  [`mailsec-probe`](https://github.com/shigeya/mailsec-probe).

## 2. Layout

| Crate / module | Role | dnsdata-go |
|---|---|---|
| `dnsdata::types` | RR type / class / opcode / rcode / algorithm tables, RFC 3597 | `types/` |
| `dnsdata::wire` | Wire-format codec, `Builder`, EDNS, SVCB parameters | `wire/` |
| `dnsdata::zone` | Zone-file reader (lenient and strict), RR handlers, `Registry`, canonical form | `zone/` |
| `dnsdata::dnssec` | DNSKEY / RRSIG / DS / NSEC / NSEC3, signature checks, root anchors | `dnssec/` |
| `dnsdata::dnssec::signer` | Whole-zone signing, keys in PKCS#8 / PEM (feature `signer`, on by default) | `dnssec/` (signer) |
| `dnsdata::resolver` | Response type, in-memory resolver over zones (tests, fixtures) | `resolver/` |
| `dnsdata::verifier` | Chain-of-trust walker, `ValidationResult` | `verifier/` |
| `dnsdata-net::auth` | Plain DNS to given servers (UDP with retransmission, TCP fallback) | `resolver/auth/` |
| `dnsdata-net::dot` | DNS over TLS (RFC 7858) | `resolver/dot/` |
| `dnsdata-net::doh` | DNS over HTTPS (RFC 8484), POST over HTTP/1.1 | `resolver/doh/` |
| `dnsdata-wasm` | Browser bindings: `Verifier`, `dohResolver` | (dnsdata-js API shape) |
| `dnsview` | The `dnsview` command | `cmd/dnsview` |

`dnsdata` builds natively and for wasm32. `dnsdata-net` (tokio, rustls) is
empty on wasm32; in the browser, `dnsdata-wasm`'s `dohResolver` uses `fetch`.

`dnsdata-net` speaks HTTP/1.1 itself (`src/http.rs`: one POST per
connection, `Content-Length` or chunked bodies, 64 KiB at most) rather than
depending on an HTTP library: a DoH exchange is a single request and
response. TLS is rustls, used only in `src/tls.rs`; DoH offers ALPN
`http/1.1` only. A provider that requires HTTP/2 answers 505 and the client
moves on to the next one. Quad9's endpoint does this, so it is not among
the native defaults (§5).

### Features of `dnsdata`

| Feature | Default | Enables |
|---|---|---|
| `signer` | on | `dnssec::signer` and the PKCS#8 / PEM features of the crypto crates |
| `keygen` | off | `signer::generate_key` (native only; pulls in `getrandom`) |
| `p256-ring` | off | P-256 signatures checked by ring instead of `p256` (native only; `dnsdata-net` and `dnsview` pass it on) |

With `p256-ring`, `dnssec/p256_verify.rs` selects the implementation when it is
compiled. Both take the same point, data and signature and give the same
results; CI runs every test with each, and a test of that module compares them
on values of r, s and the key that are out of range or changed.

`dnsdata-wasm` depends on `dnsdata` with default features off: the browser
bindings do not sign, and the signer's dependency features would otherwise
grow the module.

## 3. Public API

```rust
let verifier = Verifier::builder()
    .resolver(client.resolver(Some(deadline)))   // required
    .clock(|| unix_seconds())                    // required
    .trust_anchors(read_anchors(&json)?)         // default: builtin_root_anchors()
    .cache(Arc::new(MemoryCache::new()))         // optional
    .verified_signatures(Arc::clone(&verified))  // optional: Arc<VerifiedSignatures>
    .zone_handlers()                             // or .registry(reg)
    .step_handler(|ev| log(ev))                  // optional
    .cut_discovery(CutDiscovery::Signer)         // default: CutDiscovery::Label
    .build()?;

let result: Result<ValidationResult, ValidateError> =
    verifier.validate("example.com.", types::TYPE_A).await;
```

| dnsdata-go | dnsdata-rs |
|---|---|
| `verifier.New(opts...)` | `Verifier::builder()…build()` |
| `WithResolver`, `WithTrustAnchors`, `WithClock`, `WithCache`, `WithVerifiedSignatures`, `WithRegistry`, `WithStepHandler`, `WithCutDiscovery` | `resolver`, `trust_anchors`, `clock`, `cache`, `verified_signatures`, `registry` / `zone_handlers`, `step_handler`, `cut_discovery` |
| `CutByLabel`, `CutBySigner`; `CutFallback*` constants | `CutDiscovery::Label` / `Signer`; `CutFallback` (`as_str()` gives Go's strings) |
| `(*Verifier).Validate(ctx, qname, qtype)` | `Verifier::validate(&self, qname, qtype).await` |
| `*Result` | `ValidationResult` (`verdict`, `chain`, `insecure_at`, `insecure_reason`, `negative_reason`, `bogus_at`, `bogus_reason`, `reason_code`, `evidence`, `aliases`, `wildcard`, `answer`) |
| `(*Result).Err()` | `ValidationResult::err() -> Option<Error>` |
| `json.Marshal(result)` | `ValidationResult::to_json()` |
| sentinel errors + `errors.Is` | `verifier::Error` enum + `is_*` methods |
| `(*Result, error)` on failure | `ValidateError { error, result: Option<Box<ValidationResult>> }` |
| `resolver.Resolver` interface | `verifier::Resolver` trait (`query(name, qtype) -> QueryFuture`), `ResolverFn` for closures |

The resolver's futures are not `Send`: in the browser a query is a `fetch`
promise. Network resolvers take the deadline when they are made
(`Client::resolver(deadline)`), since there is no `context.Context`.

## 4. Requirements (Rust reading of dnsdata-go `DESIGN.md §4`)

The contract is the one in dnsdata-go `DESIGN.md §4`, whose source of truth
is mailsec-probe `DESIGN.md §16`. This section does not restate it; it says
how each clause is met in Rust. When the contract changes, change this
section with the other DESIGN files.

### MUST

1. *Goroutine-safe `Validate`.* `Verifier` is not `Send` (the resolver and
   step handler are not required to be), so one verifier serves one thread.
   Validations are independent: run one verifier per task or thread, or
   several `validate` futures of one verifier concurrently on one thread
   (`validate` takes `&self`). Building a verifier is cheap, and the
   network resolvers' deadline is per resolver, so dnsview and the browser
   bindings build one per validation.
2. *`Verdict`.* `enum Verdict { Secure, SecureNoData, SecureNxDomain,
   Insecure, Bogus, Indeterminate }`.
3. *`Chain`.* `Vec<ZoneStep>` with `dnskeys`, `ds_digests`, `signed_by` and
   `signatures: Vec<SigCheck>`; `SigCheck::result` is a `SigStatus` with the
   same strings as Go.
4. *`InsecureAt` / `BogusAt`*, 4a–4d *(reasons, aliases, wildcard, answer)*:
   the fields of the same names in snake_case, with the same content.
5. *`Evidence`.* `Evidence { dnskeys, dses, rrsigs }`, presentation strings
   per zone (a `BTreeMap`, so the JSON key order matches Go's sorted maps).
6. *Cancel / deadline.* Cancelling is dropping the `validate` future. A
   deadline is given to the resolver (`Option<Instant>`), which answers
   `resolver::Error::Timeout` once it passes; the walk turns that into
   `Error::ChainTimeout`. When a deadline passes during failover between
   servers, the network clients report `Timeout` rather than an earlier
   server's error. The verifier keeps no deadline of its own (it has no
   timer, which wasm32 would need from the host): a caller's own
   `Resolver` or `ResolverFn` that has no deadline never answers
   `Timeout`, so its validations do not end in `ChainTimeout`. Such a
   caller bounds the walk itself, by its resolver answering
   `resolver::Error::Timeout` or by dropping the future.
7. *Caller-supplied trust anchors.* `dnssec::read_anchors(&str)` reads
   root-anchors JSON the caller has loaded; `builtin_root_anchors()` is the
   default. The library reads no file.
8. *DoH providers as a list.* Native:
   `dnsdata_net::doh::ClientBuilder::providers`, POST, default Cloudflare
   then Google (Quad9 answers HTTP/1.1 with 505, see §2 and §5). Browser:
   `dohResolver({ providers })`, GET, default Cloudflare then Google
   (Quad9's endpoint does not answer cross-origin requests from a page).
9. *Direct-to-authoritative mode.* `dnsdata_net::auth::Client` (UDP / TCP)
   and `dnsdata_net::dot::Client` (TLS).
10. *JSON.* `ValidationResult` is `serde::Serialize`; `to_json()` is byte
    for byte Go's `json.Marshal` of `Result`, including the escaping of
    `<`, `>` and `&`. dnsview prints its lines without that escaping, as
    Go's dnsview does (`SetEscapeHTML(false)`).
11. *Verdict strings.* `Verdict::as_str()` and the serde form give the same
    six strings.
12. *Errors.* `validate` fails only with `Config`, `InvalidQName`,
    `Resolver`, `ChainTimeout` or `Verifier`, inside a `ValidateError` that
    also carries the result gathered so far. Bogus and Insecure are
    verdicts; `ValidationResult::err()` gives `Error::Failure` with the
    `ReasonCode`, and `is_no_ds()`, `is_sig_expired()`, … play the part of
    `errors.Is` with Go's sentinels.

    12a *(truncated responses)*: `resolver::message::to_response` answers
    `Error::Truncated` for a message with the TC flag set, so it gives no
    verdict from any resolver, the browser's JavaScript ones included. The
    clients of `dnsdata-net` and `dohResolver` take it as a failure of that
    server and try the next; `auth` first retries UDP over TCP.

### SHOULD

13. *Cache.* `trait Cache { get, put }` shared as `Arc<dyn Cache>`;
    `MemoryCache` is the unbounded in-memory one.

    13a *(signatures remembered)*: `dnssec::VerifiedSignatures`, shared as
    an `Arc` with `VerifierBuilder::verified_signatures`. It is `Send` and
    `Sync`, so that verifiers in several threads can share one.
14. *Step events.* `step_handler(Fn(&StepEvent))`, called synchronously
    inside `validate`, never after it returns.
15. *RR types as `u16`.* Throughout; `types::TYPE_*` name the constants.
16. *Memory with many validations in flight.* No global state; a verifier
    holds its options only, and a validation's state lives in its future.

### MAY

17–19 are not implemented (a hickory converter would take the place of
miekg/dns in 17).

### MUST NOT

20. Library code never calls `std::process::exit`, and malformed input is
    an error, not a panic.
21. Nothing runs before `main`; there are no statics with side effects.
22. No global state. Each verifier owns its `Registry`; `zone_handlers()`
    and `registry()` change only that verifier.
23. No file system access in the library at all.
24. No output to stdout / stderr from library code. `dnsview` is a program
    and is outside 20 and 24.

### Rust-specific rules

- `dnsdata` takes the time from the caller's clock (`Fn() -> i64`, Unix
  seconds) and never calls `SystemTime::now()`.
- `dnsdata` does not depend on `getrandom` on wasm32 (signing is
  deterministic: RFC 6979 ECDSA, Ed25519, RSA PKCS#1 v1.5; only `keygen`
  needs a random source, and it is native only).
- `dnsdata` touches no socket or file. Transports live in `dnsdata-net`
  (native) and `dnsdata-wasm` (browser).
- No HTTP library: `dnsdata-net` writes and reads HTTP/1.1 itself.
- rustls is used only inside `dnsdata-net`'s TLS module, with the ring
  provider chosen explicitly; no rustls type appears in a public API (root
  certificates are DER bytes, the server name a string).

## 5. Known differences from dnsdata-go

These are deliberate; results on the shared vectors are the same.

- The strict zone reader takes the `Registry` as an argument (Go reads a
  package default).
- `LOC` presentation does not accept hexadecimal floating-point numbers
  (Go's `strconv.ParseFloat` does).
- A network client is built once and makes a resolver per deadline
  (`Client::resolver(deadline)`); Go passes the deadline in each call's
  `context.Context`.
- TCP connections (plain DNS over TCP, DoT, DoH) to a name with several
  addresses use Happy Eyeballs as in RFC 8305: the addresses alternate
  between IPv6 and IPv4, and a new attempt starts every 250 ms (or at once
  when an attempt fails) until one connects; when none does, the error is
  the earliest address's. Go's `net.Dialer` races the first family
  against the other after 300 ms, and tries the addresses of one family
  in turn. UDP queries go to the first address, as in Go.
- The default DoH providers are Cloudflare then Google, natively as in the
  browser; Go and JS try Quad9 third. Quad9's endpoint answers HTTP/1.1
  with 505 (HTTP Version Not Supported), and `dnsdata-net` speaks
  HTTP/1.1 only (no HTTP/2), so Quad9 could never answer here.
  `doh::DEFAULT_QUAD9` remains for a caller's own list.
- `wire` has no `BuildQuery` / `RandomQueryID`: `dnsdata` reads no random
  source (on wasm32 it must not depend on `getrandom`), so
  `build_query_with_id` / `build_query_with_options` take the ID from the
  caller. `dnsdata-net` draws a random ID per query; the browser's DoH
  GET uses ID 0 (RFC 8484 §4.1).
- A private key lives in `dnssec::signer::Key`, not in `dnssec::Dnskey`
  (which stays plain data with `Eq`): Go's `DNSKey.SetPrivateKey` +
  `DNSKey.Sign` is `Key::sign`, and `Key::dnskey()` is the public key.
  Go's `NewKey(…, crypto.PrivateKey)` is `signer::parse_pkcs8_der`, so no
  RustCrypto type appears in the API. Go's `DNSKey.PublicKey()` returns a
  Go crypto key and has no counterpart: `Dnskey::key_data` is the public
  key field, and `Dnskey::verify` checks a signature under it.
  `dnssec::Zone::sign_rr` (Go `Zone.SignRR`) needs the `signer` feature.
- `Rrsig::new` (Go `NewRRSig`) counts the Labels field as RFC 4034 §3.1.3
  does, without the root and a leading wildcard, as both signers do; Go's
  `NewRRSig` counts the dots, which gives one more for `.` and for a
  wildcard owner. So `Zone::sign_rr` signs those two owners correctly,
  where Go's `Zone.SignRR` does not.
- `Zone.AddSEP` / `IsSecureEntryPoint` are not provided: deprecated in Go
  since v0.9.1, they authenticate nothing. Use `Zone::add_trusted_key`;
  the SEP flag of a key is `Dnskey::is_secure_entry_point`.
- `dnsview` exits 1 when stdout is closed (Go dies of SIGPIPE), and quotes
  `-type` values with Rust's `{:?}`, which differs from Go's `%q` for
  non-ASCII input. Only stderr and abnormal exits differ.

## 6. Porting policy

- One Go function becomes one Rust function; no redesign while porting.
- Go errors become `Result` with a typed error; nothing that Go returns as
  an error panics in Rust.
- Go table tests are ported with the same inputs and expected outputs.
  Where Go signs fixtures inside a test, the Rust test does the same with
  the signer.
- If porting exposes a bug or an API gap in a sibling, it is recorded in
  dnsdata-go `UPSTREAM_FEEDBACK.md` (`UF-NNN` for fixes, `UP-NNN` for
  features) and fixed in every sibling.
