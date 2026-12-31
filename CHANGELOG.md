# Changelog

All notable changes to dnsdata-rs are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project adheres to [Semantic Versioning](https://semver.org/).

## [0.25.1] — 2026-12-31

Released together with dnsdata-go and dnsdata-js 0.25.1. It is about records in
presentation form that the three did not read alike. **One kind of record is an error that was taken: a
CSYNC record with a type that is not known, which was written without that type.
Look for it in your zones before you upgrade.**
The validation of answers is that of 0.25.0. It is no security release.

The numbers UF-NNN are those of the
[catalogue in dnsdata-go](https://github.com/shigeya/dnsdata-go/blob/main/UPSTREAM_FEEDBACK.md).

### Changed: look at this before you upgrade

- **A type that is not known in a CSYNC record is an error, and no longer left
  out without a word** (UF-076). `CSYNC 1 0 A NOSUCH` was written as a record for
  A only, and `CSYNC 1 0 a ns`, in lowercase, as one for no type at all: a parent
  that acts on it copies less than the zone says.
  - **What to write:** the types in uppercase, and one that this library does not
    know as `TYPEnnnnn` (RFC 3597), also when it has a mnemonic: `TYPE36` for `KX`.
  - `Csync::parse` returns `Error::PresentationFormat`. `read_string` still reads the
    zone, but the `handler` of the record is `None` and its `wire_body` an
    `Error::RData`, so **signing the zone, `records_canonical` and
    `print_canonical` return an error for the whole zone**. To find the record, read
    the zone with `read_string_strict`, which has refused it since 0.25.0 and gives
    the line.
  - Received records and their validation are not concerned.

### Fixed

- `read_string_strict` reads a NAPTR record in parentheses over several lines in a
  file with CR LF; it was refused (UF-077).

## [0.25.0] — 2026-12-31

Released together with dnsdata-go and dnsdata-js 0.25.0. The three read and write the text of
records in the same way, use DoH in the same way, and look at more of what RFC
4034 and RFC 4035 have on the records of a proof. It is no security release: no
false answer was Secure. **One change gives another value without an error, the
first below: look for it in your zones before you upgrade.**
Some input is refused that was not, hence a minor release.

The numbers UF-NNN and UP-NNN are those of the
[catalogue in dnsdata-go](https://github.com/shigeya/dnsdata-go/blob/main/UPSTREAM_FEEDBACK.md).

### Changed: look at these before you upgrade

- **The value of a numbered SvcParamKey is text, no longer hexadecimal**
  (UF-058), as RFC 9460 §2.1 has it. **`key667=ab` in a zone was the octet 0xab
  and is now the two octets of `ab`, without an error.** Write `key667=\171`
  for the former, and expect text when you read such a value of a received SVCB
  or HTTPS record. Keys with a name (`alpn`, `port`, `ech`, …) and the
  validation of answers are not concerned.
- `records_canonical` and `print_canonical` return an error for a record of a
  type without an encoder whose RDATA is known only as text; two of them were
  taken for one (UF-059). Register the handlers of the types
  (`zone_handlers()`), or write the RDATA in generic form (`\#`).
- Text that a record or a name cannot hold is an error, where it was changed or
  cut before: a number above the largest of its field in MX, SOA, SRV and CAA
  records and in a TTL (UF-049), a name with an empty label (`a..b.`) or a
  character outside ASCII and a CAA tag with one (UF-051), an IPv4-mapped IPv6
  address in an A record or an `ipv4hint` (UF-052), and `nan`, `inf`, exponents
  and sizes above 90,000,000.00 m in a LOC record (UF-050). `validate` returns
  `Error::InvalidQName` for such a name, and for one of more than 255 octets,
  before any query. `read_string_strict` refuses an unknown type in the type
  list of an NSEC, NSEC3 or CSYNC record (UF-061).
- `wire::Error` has two more members, `EmptyLabel` and `NotAscii` (UF-051).
- The native DoH client refuses a provider URL with a character outside ASCII;
  write it as `%XX` (UF-056).

### Changed: validation

No answer that was not validated before is Secure now, but for a signature
whose period includes the year 2106. Some records that a zone should not have
are not used any more.

- Only records of class IN are used (UF-069). **A resolver of your own that
  does not set the class of its records has to set it (1).** `find_rrsigs` does
  not return an RRSIG of another class than the RRset.
- The times of a signature are compared as serial numbers (UF-070, RFC 4034
  §3.1.5). One that expires more than 2^31 seconds (68 years) from now is
  Bogus, `sig-expired`.
- `ttl` and `negativeTtl` in the JSON of a result can be smaller: the TTL of
  the RRSIG limits them as well (UF-071, RFC 4035 §5.3.3).
- An NSEC3 whose owner or next hash is malformed takes no part in a proof, and
  a delegation with a CNAME is not proven to have no DS. `proves_no_ds` returns
  false when CNAME is listed (UF-072).
- Where a zone has signed NSEC or NSEC3 records that contradict each other, the
  outcome does not depend on their order (UF-073).
- The bits of NSEC and RRSIG in an NSEC are not looked at (UF-074, RFC 4035
  §5.4): `Nsec::proves_no_data` returns false for both types.

### Added

- The `p256-ring` feature of `dnsdata`, `dnsdata-net` and `dnsview` has P-256
  signatures checked by `ring`, which has assembly: 47 µs for one instead of 371
  µs in the `release` profile (UP-028). It is off by default and has no effect
  on `wasm32`. The results are the same.
- The `release-fast` profile, for native programs: 194 µs for the same check
  without the feature. Install `dnsview` with `--profile release-fast`.
- `resolver::message::is_dns_message` and `DOH_MEDIA_TYPE`.

### Fixed

- The Content-Type of a DoH response is compared as a media type: in any case,
  and as a whole (UF-046).
- `[::1]` without a port is a server address for the auth and DoT clients
  (UF-055).
- In the browser bindings, a validation whose signal is aborted ends with
  `VerifierChainTimeoutError` also when the resolver does not look at the
  signal (UF-057).
- `read_string` reads CR LF line ends without the CR (UF-047), and relative
  names under `$ORIGIN .` (UF-053).
- An escaped comma in an `alpn` value is read (UF-058).
- A received CAA record with a tag that is not plain text is presented in
  generic form, which reads back (UF-051).
- `$ORIGIN` and the `-type` of `dnsview` take ASCII letters only (UF-062).

### Dependencies

- `Cargo.lock` has `ecdsa` 0.17.1 and `serde` 1.0.230 in the place of 0.17.0 and
  1.0.229, which have been yanked.

## [0.24.0] — 2026-12-29

A security release, together with dnsdata-go and dnsdata-js: a key that its
zone has revoked was still used to verify the zone's data. **Every earlier version is affected;
please upgrade.** The security advisory of this repository describes who is
affected and how. Some answers get a different verdict (see Security and
Fixed), hence a minor release.

### Security

- **A revoked DNSKEY is not used** (dnsdata-go UF-041): a key with the REVOKE
  flag verifies no signature (RFC 5011 §2.1). Affects every version through
  v0.23.0.
- **A DS RRset expanded from a wildcard needs its proof** (UF-043), as every
  other RRset does (RFC 4035 §5.3.4). Only a zone with a DS at a wildcard is
  concerned. Affects every version through v0.23.0.

### Fixed

- A signature over RP, NAPTR, AFSDB and other types without a decoder
  verifies when a name in the RDATA has uppercase letters (UF-036).
- An AAAA record with an IPv4-mapped address is presented as an IPv6 address
  and read back (UF-037).
- The algorithm of a DNSKEY, RRSIG or DS given as text may be its mnemonic
  (UF-038).

### Changed

- `evidence` in the JSON of a result always has `dnskeys`, `dses` and
  `rrsigs`, `{}` without records (UF-040).

## [0.23.0] — 2026-12-28

### Added

- **Signatures that verified can be remembered across validations**
  (dnsdata-go UP-027), for validating a number of names one after another.
  Each chain is walked from the root, so the signatures of the root and the
  top-level domains were computed again for every name. Create a
  `dnssec::VerifiedSignatures`, give it to the verifiers with
  `VerifierBuilder::verified_signatures`, and drop it when the names are
  done. The public-key computation for a signature it holds is skipped, and
  nothing else: validity windows, signers, keys and DS records are checked
  each time, and the signature counts toward the limit on signature checks. A
  result is therefore the same with and without it, whatever was validated
  before. It holds signatures that verified only, at most 4,096. One of more
  than 512 octets, or by a key of more than 1,027, the most that DNSSEC
  allows, is computed each time, with the same outcome. Without it nothing
  changes. The browser bindings do not have the option.

## [0.22.0] — 2026-12-27

A security release, together with dnsdata-go and dnsdata-js: DNS responses
made for the purpose could keep a CPU busy for seconds, or for minutes, in
one validation. No false verdict came from it. **Every earlier version is
affected; please upgrade.** The security advisory of this repository
describes who is affected and how. Some answers get a different verdict (see
Security, Fixed and Changed), hence a minor release.

### Security

- **The NSEC3 records of a response could keep a CPU busy for seconds or
  more** (dnsdata-go UF-026). Before a signature was checked, the verifier
  hashed every ancestor of the name for each of them, up to 65,535 times
  over. Two limits now apply. An NSEC3 with more than 50 iterations is not
  used in a proof (RFC 9276 §3.2; zones should use 0): in a zone with more,
  a denial or a wildcard answer is Indeterminate or Bogus, and so is an
  answer from an unsigned zone delegated from it; other signed answers stay
  Secure. And one `validate` computes at most 3,000 NSEC3 hashes, more than
  the answers of signed zones need; past that it uses no NSEC3 in a proof,
  with the same outcomes. Affects v0.15.0 through v0.21.0.
- **The keys and signatures of a zone could keep a CPU busy for minutes**
  (dnsdata-go UF-027). Key tags are not unique, and every signature was
  checked under every key with its tag, again for each step of the walk. One
  `validate` now makes at most 3,000 signature checks, more than the
  answers of signed zones need; past that the verdict is Bogus, with the
  new reason code `sig-check-limit` (`ReasonCode::SigCheckLimit`). A
  signature over the same RRset under the same keys is checked once, and a
  check counts once for each 64 KiB of the RRset. What a signed RRset has
  beyond 64 KiB counts in every answer it is looked at in, also when no
  check is left to make. An RSA key of more than 4096 bits, the most DNSSEC
  allows, verifies no signature (it was 16,384). Affects v0.15.0 through
  v0.21.0.
- **The records of earlier answers could keep a CPU busy for seconds**
  (dnsdata-go UF-032). The verifier asks for a DS record at each label of a
  name. It kept the records of all these answers together, and looked at
  all of them again after each answer. Each answer is now judged by itself,
  which also corrects some verdicts (see Fixed and Changed). Affects v0.15.0
  through v0.21.0.

### Fixed

- A DNS response with the TC (truncated) flag set, which may lack
  records, was used as if it were complete, except over UDP. A signed
  domain could be Bogus or Indeterminate, and so could an unsigned one,
  where only the answer was cut short; with a cache the truncated answer
  stayed in it. `resolver::message::to_response` now answers
  `Error::Truncated` for it, so `validate` fails with `Error::Resolver`
  (`VerifierResolverError` in the browser, also with a resolver written in
  JavaScript), and nothing is cached (dnsdata-go UF-024). No truncated
  response was found to give a false Secure verdict.
- A DNSKEY that must not sign zone data was accepted: one without the
  Zone Key flag, or with a protocol other than 3 (RFC 4034 §2.1.1 and
  §2.1.2, RFC 4035 §5.3.1). Such a key now verifies no RRSIG:
  `Zone::check_rrsig` reports `SigStatus::NoMatchingKey`, and data signed
  with it alone is Bogus (`no-matching-key`) (dnsdata-go UF-025). Only a
  key in a DNSKEY RRset that itself verified was affected, so this could
  not be used without the zone's keys.
- The answers of one zone were joined before they were judged (dnsdata-go
  UF-032). With a server that gives an RRset other data or signatures in
  the next answer, as one that signs when it is asked does, the joined
  RRset had no valid signature: a type that does not exist at a name was
  Indeterminate, an alias whose target changes Bogus, and a negative answer
  had no `negative_soa`. Each answer is now judged by itself.
- A name whose top-level domain does not exist was Indeterminate although
  the root zone, signed with NSEC, denies it. It is SecureNxDomain
  (dnsdata-go UF-028).
- A query of type DS at a signed delegation was Bogus (`no-rrsig`) with
  `CutDiscovery::Label`, the default. It is Secure: the DS is data of the
  parent zone (RFC 4035 §2.4) (dnsdata-go UF-029).
- A query of type RRSIG answered with RRSIGs was Bogus. An RRSIG is not
  signed itself (RFC 4035 §2.2), so the verdict is Indeterminate
  (dnsdata-go UF-030).
- A DS with a SHA-1 digest is ignored where the delegation has one with a
  SHA-256 digest and a supported algorithm (RFC 4509 §3) (dnsdata-go
  UF-031). A zone whose keys match the SHA-1 one only is Bogus
  (`ds-mismatch`).
- White space in the digest of a trust anchor, which RFC 4034 §5.3 allows,
  made the anchor unreadable, and it was left out without a word: the
  verdict was Bogus (`trust-anchor-mismatch`). It is now read, and so are
  line ends within the digest of a DS, the key of a DNSKEY and the signature
  of an RRSIG given as text; spaces and tabs already were (dnsdata-go
  UF-034). When no trust anchor matches, `bogus_reason` names those whose
  digest is empty or not hexadecimal.
- In records given as text, some letters outside ASCII were read as ASCII
  ones: U+0131 and U+017F as "I" and "S" in the hashes of an NSEC3, and
  U+212A and U+0130 as "k" and "i" in the names of SvcParamKeys (dnsdata-go
  UF-035). Such a record is now malformed. No forged data could be made to
  verify that way, and records read off the wire do not have these letters.

### Changed

- The DoH and DoT clients of `dnsdata-net`, its auth client over TCP, and
  `dohResolver` of `dnsdata-wasm` take a response with the TC flag set as
  a failure of that server and try the next one. So `query` and
  `query_raw`, which return the response as received, no longer return one
  with the flag set (over UDP they never did); when every server
  truncates, `is_truncated()` of the error is true (new variants
  `doh::Error::Truncated`, `dot::Error::Truncated`,
  `auth::Error::TruncatedOverTcp`), and in the browser its `cause` is a
  `DoHTruncatedError`. A truncated UDP reply is retried over TCP as
  before.
- **An answer that lacks some of its proof can get another verdict**
  (dnsdata-go UF-032). A proof is taken from the answer to the query alone;
  what is missing there is no longer made up for by the answers to the DS
  queries before it. DNSSEC has every server send the whole proof (RFC 4035
  §3.1, RFC 5155 §7.2), but behind a server or a forwarder that leaves out
  NSEC or NSEC3 records or their RRSIGs, a negative or a wildcard answer
  that was Secure or Insecure can now be Indeterminate or Bogus. If you see
  that after the upgrade, ask the zone's own servers or another resolver.
- A query that does not follow a CNAME, such as one of type RRSIG, `*` or
  AXFR, for a name that a wildcard CNAME in an Opt-Out span answers is
  Indeterminate with `CutDiscovery::Label` too, where it was Insecure.
  `Label` and `Signer` now give the same verdicts.
- `dnsdata-wasm` is built for size (`opt-level = "z"`, as before), and the
  README now says what that costs. Built with `cargo build --release` and
  `wasm-bindgen`, without the names of functions, the module is 651 KB (251 KB
  with gzip); with `opt-level = 3` it is 818 KB (316 KB) and takes 22 to 28%
  less time.

### Added

- `resolver::message::is_truncated`, for a caller's own transport.

## [0.21.0] — 2026-12-26

A security release, together with dnsdata-go and dnsdata-js: the
verifier could accept forged DNS responses. **Every earlier version is
affected; please upgrade.** The security advisories of this repository
describe who is affected and how. Some answers get a different verdict
(see Changed), hence a minor release.

### Security

- **Data signed with a key that is not the zone's could be Secure**
  (dnsdata-go UF-021). A DNSKEY whose owner name was spelled differently
  from the zone's was used without having been verified, the DS records
  of the parent were consulted without having been verified, and a second
  DNSKEY answer could add a key to a DNSKEY result. The verifier now
  treats all spellings of a name as the same name, with one RRset, and
  uses only the keys of the DNSKEY RRset that chained to the DS. Affects
  v0.15.0 through v0.20.0.
- **Records that prove nothing were accepted as denial and wildcard
  proofs** (dnsdata-go UF-022), so that existing data could be
  SecureNxDomain or SecureNoData, a signed zone Insecure, or a wildcard's
  data Secure at a name it does not apply to. Now: the next closer name
  is taken only from an RRSIG that verifies; an NSEC whose next name is
  below a name does not prove that name absent; an NSEC or NSEC3 expanded
  from a wildcard is not used; the records of a delegation or a DNAME do
  not deny the names below it, nor those of an apex its DS; an Opt-Out
  span needs the closest encloser proof; a type bitmap says nothing about
  a query for `*` and the other types 128 to 255; a query of type CNAME or
  `*` is not decided by what is at the target of a CNAME, nor one of type
  CNAME by what is at that of a DNAME; and the NSEC of the parent zone is
  not the Secure answer to a query for the NSEC at a delegation. Affects
  v0.15.0 through v0.20.0.
- **Records given to the verifier as text could say more than was
  signed** (dnsdata-go UF-023). RRSIG dates outside the 32 bits of the
  field were read, so an expired signature could be made to look current;
  the target of an alias and the value of an answer could include extra
  text after the signed data. The resolvers of `dnsdata-net` and
  `dnsdata-wasm` read records off the wire and are not affected. Affects
  v0.15.0 through v0.20.0.
- The TTL reported with a Secure answer could be longer than the signed
  one, with every resolver (dnsdata-go UF-023, RFC 4035 §5.3.3). Affects
  v0.15.0 through v0.20.0.
- `dnssec::Zone::check_rrsig`, `verify_rrsig`, `check_rrset` and
  `verify_rrset` reject (`SigStatus::Invalid`, no error) an RRSIG when the
  RRset's name is not at or below its signer, when its Labels field is
  above the name's label count (RFC 4035 §5.3.1), or when the wildcard
  owner it rebuilds is not within the signer
  (draft-zhang-dnssec-wildcard-validation-03 §4.1). Before, code that put
  the DNSKEYs of several zones in one `dnssec::Zone` could accept data at
  a name in a parent zone signed by a child zone's key, as described in
  "Mind the Gap" (arXiv 2512.11431). The verifier already rejected data
  of this shape (dnsdata-go UF-020). Affects v0.15.0 through v0.20.0.

### Changed

- An Opt-Out response without the closest encloser proof that RFC 5155
  §7.2.4 has servers send is Indeterminate, or Bogus when it comes with
  unsigned data; it was Insecure.
- A wildcard answer, an NXDOMAIN or a wildcard NODATA whose next closer
  name is in an Opt-Out span is Insecure with the reason code `opt-out`,
  also when the DS answers did not show the span; it could be Secure,
  SecureNxDomain or SecureNoData (RFC 5155 §9.2).
- A query for a type from 128 to 255, such as `*`, is Indeterminate at a
  name that has records; it was SecureNoData, also for a complete answer
  (RFC 6840 §4.2), or, at the owner of a CNAME, the outcome at its target
  (RFC 1034 §3.6.2).
- A query of type CNAME, NSEC or RRSIG does not follow a CNAME at the name
  asked for (RFC 1034 §3.6.2, RFC 4035 §2.5); the verifier did when the
  answer lacked the record. Without the record or a proof that it does not
  exist, the verdict is Indeterminate.
- A query of type CNAME below a DNAME is Indeterminate, also when the
  answer has the CNAME synthesised from the DNAME, which has no signature.
  It was Bogus, or the outcome at the DNAME's target when the answer lacked
  the CNAME (RFC 6672 §3.1).
- In a zone with NSEC3, a query of type NSEC at the owner of a CNAME is
  SecureNoData when its NSEC3 is in the answer; the CNAME kept that from
  being a proof (RFC 4035 §2.5). `resolver::memory` sends the NSEC3; it
  sent the CNAME.
- A query of type NSEC at a delegation that is answered with the NSEC of
  the parent zone is Indeterminate. It was Bogus, or Secure with
  `CutDiscovery::Signer`. A server of both zones may answer so (RFC 4035
  §3), but that record does not list the types at the name.
- In a zone with NSEC, a name whose wildcard is an empty non-terminal is
  SecureNoData; it was SecureNxDomain (RFC 4592 §2.2.2).
  `resolver::memory` answers such a name with NODATA; it answered
  NXDOMAIN.
- A negative answer whose only NSEC or NSEC3 records are of the kinds no
  longer used (see Security) is Indeterminate. An NSEC3 with an unknown
  flag is ignored (RFC 5155 §8.2).
- `verifier::ValidationResult::answer` holds what was signed: `value` is
  the presentation form of the RDATA, as for a record read off the wire
  (for a type the library does not decode the RFC 3597 form, also when
  the record was given as text), the owner and signer names are written
  as names read off the wire are, in the letter case received, and a
  record received twice is listed once.
- The `ttl` in an answer, an alias step and `NegativeSoa` is not above
  the signed original TTL, nor above the time until the signature expires
  (RFC 4035 §5.3.3). It was the TTL received.
- `zone::Zone` finds an RRset under any spelling of its owner name:
  letter case, escapes and the final dot make no difference. Each record
  keeps the spelling it was added with. `dnssec::equal_canonical_names`
  reads escapes and folds ASCII letters only (RFC 4343).
- An RRset with records of more than one class does not verify, and
  `dnssec::signer::sign_zone` returns an error for one
  (`dnssec::Zone::sign_rr` returns `Ok(None)`). `dnssec::Rrsig::parse`
  rejects a date before 1970 or after 2106.
- Only the RRSIGs by the zone the verifier walked to are checked; for the
  DS of a delegation on the way that is the parent zone. An RRSIG by
  another signer is no longer listed in `ValidationResult::chain`, and an
  RRset with no RRSIG by its zone has the reason code `no-rrsig` (it was
  `no-matching-key`); `verifier::Error::is_sig_invalid()` holds for both.
- For a wildcard just below the root, `WildcardInfo::source` is `*.`; it
  was `*..`.

### Fixed

- An answer that writes owner names with upper-case letters validates; it
  could be Bogus. The records of one RRset may even differ in it.
- A query for a wildcard's own name, such as `*.example.test.`,
  validates; it was Bogus with `wildcard-proof-missing` (RFC 4034
  §3.1.3).
- `dnssec::Zone::find_rrsigs` compares its signer filter as a DNS name,
  not as a string.
- Documentation: the entry of 0.19.0 below says that
  `CutDiscovery::Signer` gives the same verdict as the default. Two kinds
  of query differ. One of type DS at a signed delegation is Secure with
  `Signer` and Bogus with `Label`; one of type RRSIG or `*` that a wildcard
  CNAME in an Opt-Out span answers is Insecure with `Label`, and Bogus or
  Indeterminate with `Signer`.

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
