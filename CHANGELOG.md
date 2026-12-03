# Changelog

All notable changes to dnsdata-rs are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

The first release. It is to carry the version of dnsdata-go and
dnsdata-js whose features it has (0.14.0), and from then on the three
are released together: the same minor version means the same features.
It passes the shared test vectors, and gives the same verdicts, the same
`Result` JSON and the same presentation strings and wire output as
dnsdata-go.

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
  speaks plain DNS only).
- Zone signing and PKCS #8 keys are behind the `signer` feature (on by
  default); generating keys is behind `keygen` (off, native only).
- No global registry of record handlers: a verifier, a zone or the
  strict reader takes its `Registry`.
- `LOC` presentation does not accept hexadecimal floating-point
  numbers.
