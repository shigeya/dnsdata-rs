# Changelog

All notable changes to dnsdata-rs are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project adheres to [Semantic Versioning](https://semver.org/).

## [0.20.0] — 2026-12-08

Released together with dnsdata-go and dnsdata-js 0.20.0. Several public
enums become `#[non_exhaustive]`, so an exhaustive `match` on them
needs a wildcard arm; before 1.0 that is a minor release. dnsdata-go
and dnsdata-js gain `dnsview -transport`, which this `dnsview` already
had.

### Changed

- Public enums whose set of values can grow are `#[non_exhaustive]`, so
  later variants do not break callers: a `match` on one of them needs a
  wildcard arm, and an exhaustive `match` written against 0.19 no longer
  compiles. The JSON and the strings are unchanged.
  - `verifier::StepKind` (a new step kind came with 0.19.0).
  - `verifier::Error` (dnsdata-go adds sentinels).
  - `dnssec::SigStatus` (the `signatures[].status` values).
  - `resolver::Error`.
  - `dnsdata_net::auth::Error`, `dnsdata_net::dot::Error` and
    `dnsdata_net::doh::Error` (the transport failures).
  `Verdict` (the six verdicts of the shared contract, MUST 2) and
  `AliasType` (CNAME, DNAME) stay exhaustive: matching all of their
  values is meant to compile.
- CI uses `actions/checkout@v5`.
- `dnsview -transport udp|dot|doh` is no longer a difference from
  dnsdata-go: dnsdata-go and dnsdata-js have it too (dnsdata-go
  UP-023), with the same arguments and lines.

## [0.19.0] — 2026-12-07

Released together with dnsdata-go and dnsdata-js 0.19.0. The verifier
can find the zone cuts from the RRSIG signer names and ask for the DS at
the cuts only (dnsdata-go UP-026). It is opt-in and the default walk is
unchanged. `StepKind` gains a variant, so an exhaustive `match` on it
needs the new arm; before 1.0 that is a minor release.

### Added

- Opt-in zone-cut discovery from RRSIG signer names (dnsdata-go
  UP-026): `Verifier::builder().cut_discovery(CutDiscovery::Signer)`.
  The verifier asks for the answer first, takes the zone that signed it
  from the RRSIG signer name, and climbs through the signers of the DS
  RRsets to the root, so it asks for the DS at the zone cuts only, not at
  every label. The chain is then verified from the root down as before;
  the verdict and `chain` are the same, and `evidence` lacks the denial
  records of the DS queries at names that are not cuts. When the answer
  or a DS on the way gives no usable signer (an unsigned answer, among
  others) the label walk is used and a `cut-fallback` step
  (`StepKind::CutFallback`, detail a `CutFallback` string) is emitted. A
  negative answer takes its signer from the RRSIG over the SOA only. The
  default, `CutDiscovery::Label`, is unchanged. `CutDiscovery` and
  `CutFallback` are `#[non_exhaustive]`. Same in dnsdata-go and
  dnsdata-js.
- `dnsview -cut-discovery label|signer` (default `label`).
- The verifier golden from dnsdata-go gains three scenarios run with
  `CutDiscovery::Signer`.

### Changed

- `verifier::StepKind` has the new variant `CutFallback`: an exhaustive
  `match` on `StepKind` written against 0.18 no longer compiles.

## [0.18.0] — 2026-12-07

Released together with dnsdata-go and dnsdata-js 0.18.0. The reason
code of an insecure delegation says how it was found (dnsdata-go
UF-019). Two cases that were `NoDs` now have variants of their own, and
`ReasonCode` is `#[non_exhaustive]`; an exhaustive `match` on it needs a
wildcard arm. Before 1.0 that is a minor release.

### Changed

- `verifier::ValidationResult::reason_code` tells the three kinds of
  insecure delegation apart (dnsdata-go UF-019). `ReasonCode::NoDs`
  (`no-ds`) now means only a DS proven absent by an NSEC, or by an NSEC3
  matching the child's name. An NSEC3 with the Opt-Out flag covering the
  child's name (RFC 5155 §6, §9.2) gives the new `ReasonCode::OptOut`
  (`opt-out`): it proves no signed delegation there, not that the DS is
  absent. A DS RRset holding no DS of an implemented algorithm and digest
  type (RFC 4035 §5.2, RFC 6840 §5.2; dnsdata-go UF-017) gives the new
  `ReasonCode::DsUnsupported` (`ds-unsupported`). Both were `NoDs`
  before. The verdict, `insecure_at` and `insecure_reason` are unchanged,
  and `Error::is_no_ds()` holds for all three. Same in dnsdata-go and
  dnsdata-js; the JSON stays byte for byte that of dnsdata-go.
- `verifier::ReasonCode` is `#[non_exhaustive]`: a `match` on it needs a
  wildcard arm, and later codes can be added without breaking callers.
  An exhaustive `match` written against 0.17 no longer compiles.
- Shared vectors (`testdata/signed/cases.json`, copied from dnsdata-go)
  pin `reasonCode: "no-ds"` on `www.insecure.test.`. The verifier golden
  from dnsdata-go gains an Opt-Out scenario.

## [0.17.0] — 2026-12-07

Released together with dnsdata-go and dnsdata-js 0.17.0. A secure
negative answer carries the SOA it came with and its negative-caching
TTL, and each alias hop its record's TTL (dnsdata-go UP-025). New
fields only; no existing field changes its name or meaning, hence a
minor release.

### Added

- `verifier::ValidationResult::negative_soa: Option<NegativeSoa>` (JSON
  `negativeSoa`, omitted when `None`): on a `SecureNoData` or
  `SecureNxDomain` verdict, the SOA the negative answer carried, from the
  zone that gave it (the terminal zone after alias hops), when one of its
  RRSIGs verifies: `zone`, the SOA's `ttl` as received, its `minimum`
  field, and `negative_ttl`, the smaller of the two, how long the
  negative answer may be cached (RFC 2308 §5). Without a verifiable SOA
  it is `None` and the verdict is unchanged, as the SOA is not part of
  the denial proof (dnsdata-go UP-025). Same in dnsdata-go and
  dnsdata-js; the JSON stays byte for byte that of dnsdata-go.
- `verifier::AliasStep::ttl: u32` (JSON `aliases[].ttl`): the TTL of the
  signed CNAME or DNAME record of the hop as received; for a DNAME hop,
  the DNAME's (dnsdata-go UP-025).
- Shared vectors (`testdata/signed/cases.json`, copied from dnsdata-go):
  the optional case keys `negativeSoa` and `aliasTtls` on the negative
  and alias cases, and a case for the empty non-terminal
  `wild.example.test.` (NODATA). The Go-generated `Result` golden
  carries both fields.

### Changed

- `resolver::memory` puts the apex SOA and its RRSIGs in every NODATA and
  NXDOMAIN answer, as the authority section of a signed negative answer
  carries them (RFC 4035 §3.1.3); they were missing.

## [0.16.0] — 2026-12-04

Released together with dnsdata-go and dnsdata-js 0.16.0. A CNAME or
DNAME hop synthesised from a wildcard carries its `WildcardInfo`, and
it needs the proof that the next closer name does not exist; without
it the hop is Bogus where it was Secure (dnsdata-go UP-024). Both
change what callers see, hence a minor release.

### Added

- `verifier::AliasStep::wildcard: Option<WildcardInfo>` (JSON
  `aliases[].wildcard`, omitted when `None`): a CNAME or DNAME hop whose
  record was synthesised from a wildcard carries the same `WildcardInfo`
  as `ValidationResult::wildcard`, which still describes only the
  terminal answer (dnsdata-go UP-024). Same in dnsdata-go and
  dnsdata-js. The JSON stays byte for byte that of dnsdata-go.
- Shared vectors (`testdata/`, copied from dnsdata-go): the wildcard
  CNAMEs `*.wc` and `*.wcw`, two cases for them, and the optional case
  keys `wildcard` and `aliasWildcards`.

### Fixed

- A CNAME or DNAME synthesised from a wildcard now needs the proof that
  the next closer name does not exist, as a wildcard answer always has
  (RFC 4035 §5.3.4); without it the hop is Bogus with
  `wildcard-proof-missing` and is not followed. It was followed as
  Secure.

## [0.15.0] — 2026-12-03

The first release. It is released together with dnsdata-go and
dnsdata-js 0.15.0, and from then on the three are released together:
the same minor version means the same features. It passes the shared
test vectors, and gives the same verdicts, the same `Result` JSON and
the same presentation strings and wire output as dnsdata-go 0.15.0,
including the fixes below that dnsdata-go and dnsdata-js make in 0.15.0
(numbered as in dnsdata-go's `UPSTREAM_FEEDBACK.md`).

### Added

- `dnsdata`: the library, with dnsdata-go's packages as modules
  (`types`, `wire`, `zone`, `dnssec`, `verifier`, `resolver`), including
  the strict master-file reader, the zone signer (`dnssec::signer`, NSEC
  and NSEC3), the in-memory authority (`resolver::memory`) and the OPKEY
  RDATA read from TLSA RRsets. It builds natively and for
  `wasm32-unknown-unknown`, reads no clock and no random source, and
  touches no socket or file.
- `dnsdata-net`: native resolvers on tokio: plain DNS over UDP / TCP
  with retransmission, DNS over TLS, and DNS over HTTPS (POST over
  HTTP/1.1, without an HTTP library), each with the CD bit as an option.
- `dnsdata-wasm`: browser bindings with dnsdata-js's option names:
  `Verifier` (`validate`, `validateJson`) and a `fetch`-based
  `dohResolver` (GET).
- `dnsview`: dnsdata-go's command.

### Shared with dnsdata-go and dnsdata-js 0.15.0

Behaviour that differs from their 0.14.0; dnsdata-rs has it from its
first release.

- The key of an RRSIG in `Result.evidence.rrsigs` names the type the
  RRSIG covers, not the type of the query whose answer carried it
  (UF-012): the RRSIG of an NSEC that denies DS at `www.example.test.`
  is under `www.example.test./NSEC`, not `www.example.test./DS`.
- A delegation whose authenticated DS RRset holds no DS with an
  algorithm and a digest type the library implements is Insecure,
  reason code `no-ds` (UF-017, RFC 4035 §5.2, RFC 6840 §5.2), not
  Bogus. `dnssec::supports_algorithm` and
  `dnssec::supports_digest_type` say what is implemented.
- `Result.evidence` lists each DNSKEY, DS and RRSIG value once, also
  after CNAME / DNAME hops (UF-011).
- `ResourceRecord::wire_body` fails with an RDATA format error when the
  type's handler rejects the value and the record holds no received
  octets (UF-013), instead of writing no RDATA.
- Domain names are presented and read with the RFC 1035 §5.1 escapes
  (UF-014): a label octet `.` or `\` is written `\.` or `\\`, and an
  octet outside 0x21–0x7e (white space, control octets, 0x80–0xff,
  which were U+FFFD before) as `\DDD`; the name encoders, the strict
  zone reader and the label helpers read `\X` and `\DDD`, and only a dot
  that is not escaped ends a label. So every name survives decode →
  encode, and canonical order compares the octets with only the ASCII
  letters lower-cased. `wire::split_labels`, `wire::unescape_label`,
  `wire::is_fully_qualified` and `wire::Error::BadEscape`. A name whose
  last label ends in an escaped dot (`a\.`) is relative wherever a name
  is checked for being absolute (the query builder, `$ORIGIN`, the
  owners of `Zone::read_string`, key owners, the `sign_zone` apex, the
  memory authority's apex and `dnssec::equal_canonical_names`);
  `wire::trim_final_dot`.
- The default DoH providers are asked Cloudflare first, then Google, the
  order of dnsdata-go, which dnsdata-js now follows too (UF-018; it
  asked Google first). dnsdata-rs leaves Quad9 out (below).

### Differences from dnsdata-go

Deliberate; [DESIGN.md](./DESIGN.md) §5 has the full list.

- The default DoH providers are Cloudflare then Google, without Quad9,
  whose endpoint does not answer HTTP/1.1 (natively) or cross-origin
  requests (in the browser).
- TCP, DoT and DoH connections to a name with several addresses use
  Happy Eyeballs (RFC 8305, 250 ms).
- The DoH client takes a `timeout` and `root_certificates`, and the DoT
  client a `server_name`, on their builders, in place of Go's options
  for the HTTP client, dialer and TLS configuration.
- `dnsview -transport udp|dot|doh` chooses the transport (Go's dnsview
  speaks plain DNS only; proposed to the siblings as UP-023).
- Zone signing and PKCS #8 keys are behind the `signer` feature (on by
  default); generating keys is behind `keygen` (off, native only).
- No global registry of record handlers: a verifier, a zone or the
  strict reader takes its `Registry`.
- `LOC` presentation does not accept hexadecimal floating-point
  numbers.
