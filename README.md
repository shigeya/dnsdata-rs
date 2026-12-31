# dnsdata-rs

DNS wire format, zone data and DNSSEC chain validation in Rust, for native
programs and for the browser (`wasm32-unknown-unknown`).

> **Status: 0.25.0.** The library, the network resolvers (plain DNS, DNS
> over TLS and DNS over HTTPS), the browser bindings and `dnsview` are
> ported from dnsdata-go and have its features. Released together with
> dnsdata-go and dnsdata-js 0.25.0; the three keep the same version
> numbers. Not published to crates.io; depend on the git repository.

See [DESIGN.md](./DESIGN.md) for the API and how it meets the shared
contract, and [CHANGELOG.md](./CHANGELOG.md) for the changes.

## Installation

The crates are not published to crates.io. Depend on a tag of this
repository:

```toml
[dependencies]
dnsdata = { git = "https://github.com/shigeya/dnsdata-rs", tag = "v0.25.0" }
dnsdata-net = { git = "https://github.com/shigeya/dnsdata-rs", tag = "v0.25.0" }
```

`dnsdata-net` is needed only for the native network resolvers. The
`signer` feature of `dnsdata` (zone signing and PKCS #8 keys) is on by
default; `keygen` (fresh keys, native only) and `p256-ring` (below) are off.

Install `dnsview` with:

```sh
cargo install --git https://github.com/shigeya/dnsdata-rs --tag v0.25.0 --profile release-fast dnsview
```

`release-fast` is built for speed (`opt-level = 3`), the plain `release`
profile for size (`"z"`), which the wasm module needs more than a native
program does. A profile is of the workspace that is built, so a program that
depends on `dnsdata` sets its own.

#### P-256 signatures with ring

Most signatures in the DNS are P-256 ones (algorithm 13). With the
`p256-ring` feature of `dnsdata`, `dnsdata-net` or `dnsview`, they are checked
by [ring](https://crates.io/crates/ring), which is partly written in assembly
and C, instead of by the `p256` crate. The results are the same, and the test
suite runs with both.

| Profile | `p256` | `p256-ring` | `dnsview` |
|---|---|---|---|
| `release` | 371 µs | 47 µs | 2.5 MB |
| `release-fast` | 194 µs | 46 µs | 2.8 MB |

The time of one signature check on an Apple M1 Ultra, and the size of the
program. The feature is for native targets: on wasm32 it does nothing. Cargo
builds one `dnsdata` for the whole program, so if one of its crates enables
the feature, every P-256 check in the program is ring's.

## Usage

### Native

Validate a name over DNS over HTTPS (the default providers are Cloudflare,
then Google) against the built-in IANA root anchors. The verifier's
futures are not `Send`, so one thread runs them. The full program is
[`crates/dnsdata-net/examples/validate.rs`](./crates/dnsdata-net/examples/validate.rs).

```rust
use std::time::{Duration, Instant};

use dnsdata::types::TYPE_A;
use dnsdata::verifier::Verifier;
use dnsdata_net::doh;

let client = doh::Client::builder().build();
let verifier = Verifier::builder()
    .resolver(client.resolver(Some(Instant::now() + Duration::from_secs(10))))
    .clock(unix_seconds) // the caller's clock, Unix seconds
    .build()?;
let result = verifier.validate("example.com.", TYPE_A).await?;
println!("{}", result.to_json()); // dnsdata-go's Result JSON
```

`dnsdata_net::auth::Client` queries named servers over UDP / TCP instead,
and `dnsdata_net::dot::Client` over TLS.

To validate a number of names one after another, give the verifiers a cache
(`cache`, with `verifier::MemoryCache`) and an
`Arc<dnssec::VerifiedSignatures>` (`verified_signatures`). The records of the
root and the top-level domains are then asked for once, and the signatures
over them computed once. The results are the same as without the latter.

### Browser

`crates/dnsdata-wasm` exports `Verifier` and `dohResolver` to JavaScript
(wasm-bindgen), with the option names of dnsdata-js's `VerifierOptions`.
Queries are `fetch` GETs (RFC 8484).

```js
const verifier = new Verifier({ resolver: dohResolver({}) });
const result = await verifier.validate("example.com.", 1); // 1 = A
console.log(result.verdict); // "secure", "insecure", "bogus", …
```

`trustAnchors` (root-anchors JSON), `now` (`() => Date`) and
`zoneHandlers` are optional; `validate` takes an `AbortSignal` third, and
`validateJson` resolves to the JSON text.

The release profile builds the module for size (`opt-level = "z"`). To build
it for speed, set `CARGO_PROFILE_RELEASE_OPT_LEVEL=3`:

| `opt-level` | Module | With gzip | A validation that uses up the limits |
|---|---|---|---|
| `"z"` | 651 KB | 251 KB | 8 to 13 s |
| `3` | 818 KB | 316 KB | 7 to 9 s |

Keep `"z"` if the page validates a few names: the smaller module loads sooner.
Take `3` if it validates many, or if the time of the worst response matters. In
either case give `wasm-bindgen` the option `--remove-name-section`: without it
the module also carries the names of its functions, which only a debugger reads.

```sh
CARGO_PROFILE_RELEASE_OPT_LEVEL=3 cargo build --release -p dnsdata-wasm --target wasm32-unknown-unknown
wasm-bindgen --target web --remove-name-section --out-dir pkg \
  target/wasm32-unknown-unknown/release/dnsdata_wasm.wasm
```

Measured with v0.22.0, built as above, in Node.js v24 on an Apple M1 Ultra.
The limits are 3,000 signature checks and 3,000 NSEC3 hashes in one validation, which only
responses made for the purpose reach; one of an ordinary name makes some 10
signature checks. The validation runs on the thread that calls it, so call it
from a Web Worker if the page has to stay responsive with such responses.

### dnsview

```
dnsview -server ADDR [-transport udp|dot|doh] [-type A,AAAA] [-anchors FILE] [-cd] [-opkey] [-cut-discovery label|signer] [-timeout 10s] NAME...
```

Validates each NAME against one server and prints each result as one line
of JSON, as dnsdata-go's `dnsview` does. `-server` is `ip[:port]` for
`udp` (TCP on truncation), `host[:port]` for `dot`, and an `https://` URL
for `doh`. `-cut-discovery signer` finds the zone cuts from the RRSIG
signer names, asking for the DS at the cuts only, instead of at every
label (`label`, the default). `dnsview -h` lists the flags.

## Sibling implementations

`dnsdata-rs` is one of three sibling implementations of the same library:

| Repository | Language |
|---|---|
| [`shigeya/dnsdata-go`](https://github.com/shigeya/dnsdata-go) | Go |
| [`shigeya/dnsdata-js`](https://github.com/shigeya/dnsdata-js) | TypeScript |
| `shigeya/dnsdata-rs` (this one) | Rust |

The three share their test vectors and aim for the same results: the same
validation verdicts, the same JSON shape for a validation result, and the
same presentation strings and wire output. The API follows each language's
idioms (in Rust: `snake_case`, builders instead of option functions, an
error `enum` instead of sentinel errors, `async` resolvers).

## Layout

| Crate | Contents |
|---|---|
| `crates/dnsdata` | The library. Modules mirror dnsdata-go's packages (`types`, `wire`, `zone`, `dnssec`, `verifier`, `resolver`). Builds natively and for wasm32. |
| `crates/dnsdata-net` | Network resolvers for native programs (tokio): plain DNS over UDP / TCP with retransmission, DNS over TLS, and DNS over HTTPS (POST over HTTP/1.1, written here; no HTTP library). TLS is rustls with the ring provider, kept behind one internal module. Empty on wasm32. |
| `crates/dnsdata-wasm` | Browser bindings (wasm-bindgen). |
| `crates/dnsview` | The `dnsview` command (dnsdata-go's `cmd/dnsview`): validates queries against one server and prints each result as one line of JSON. `-transport udp\|dot\|doh` (plain DNS over UDP / TCP by default). |
| `testdata/` | Shared test vectors, byte-identical to dnsdata-go's `testdata/`. |

## Design rules

- `dnsdata` is pure Rust by default. DNS and DNSSEC are implemented here;
  signature verification uses the RustCrypto crates (`rsa`, `p256`, `p384`,
  `ed25519-dalek`, `sha1`, `sha2`) with default features off. Two things are
  not pure Rust, and both are ring: the TLS of `dnsdata-net`, and P-256 with
  the `p256-ring` feature.
- No global state, no reads of the system clock or a random source inside the
  library (the caller passes a clock), no output to stdout / stderr, no file
  system writes.
- The library must not depend on `getrandom` on wasm32 (checked in CI).

## Building

The toolchain is pinned in `rust-toolchain.toml` (rustup installs it on first
use). Run cargo from the repository root so the pin applies.

```sh
cargo test --workspace
cargo build --workspace --target wasm32-unknown-unknown --release
```

## License

MIT. See [LICENSE](./LICENSE).
