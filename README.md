# dnsdata-rs

DNS wire format, zone data and DNSSEC chain validation in Rust, for native
programs and for the browser (`wasm32-unknown-unknown`).

**Status: in progress.** The library, the network resolvers (plain DNS,
DNS over TLS and DNS over HTTPS), the browser bindings and `dnsview` are
ported from dnsdata-go. See [DESIGN.md](./DESIGN.md) for the API and how it
meets the shared contract.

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

- Pure Rust. DNS and DNSSEC are implemented here; signature verification uses
  the RustCrypto crates (`rsa`, `p256`, `p384`, `ed25519-dalek`, `sha1`,
  `sha2`) with default features off.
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
