# CLAUDE.md — dnsdata-rs

Operating notes for working in this repository with Claude Code.

## Lineage

```
wide-cpp-lib (C++) → dnsdata-js (TypeScript) ⇄ dnsdata-go (Go)
                                                  ⇅
                                             dnsdata-rs (Rust)   ← here
```

- Siblings: [`shigeya/dnsdata-go`](https://github.com/shigeya/dnsdata-go) and
  [`shigeya/dnsdata-js`](https://github.com/shigeya/dnsdata-js). The Rust code
  is ported from dnsdata-go; all three are maintained side by side.
- The API contract (MUST / SHOULD / MAY / MUST NOT) is the one mirrored in
  dnsdata-go `DESIGN.md §4`. Its source of truth is
  [`shigeya/mailsec-probe`](https://github.com/shigeya/mailsec-probe) `DESIGN.md §16`.

## Design rules

- **Pure Rust.** DNS and DNSSEC are implemented here (no hickory, no `domain`).
  Crypto comes from RustCrypto with default features off. The opt-in
  `p256-ring` feature is the one exception; run the tests with it too.
- `crates/dnsdata` builds for `wasm32-unknown-unknown` as well as natively. It
  must not depend on `getrandom` there (CI checks this), must not call
  `SystemTime::now()` (the caller passes a clock), and must not touch sockets
  or files. Network resolvers live outside the core crate.
- No global state. Each `Verifier` owns its RR handler registry.
- Never write to stdout / stderr from library code; never `process::exit`.
- The `Result` JSON (field names and values), `Verdict` strings, reason codes,
  presentation strings and wire output must be byte-for-byte the same as
  dnsdata-go. Names and error types follow Rust idioms.

## Porting workflow

1. Read the Go source (`<pkg>/<file>.go`) and its `_test.go`.
2. Write the Rust module at the matching path (`<pkg>/<file>.rs`).
3. Port the Go table tests with the same inputs and expected outputs.
4. Run `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`,
   and the wasm32 build.

If porting exposes a bug or an API gap in Go or TypeScript, record it in
dnsdata-go `UPSTREAM_FEEDBACK.md` and fix it in every sibling, not only here.

## Shared test vectors

`testdata/` is a byte-identical copy of dnsdata-go's `testdata/` (the shared
files). Never edit it here: change it in dnsdata-go, then copy it to the
siblings. CI compares it with dnsdata-go.

## Toolchain

Pinned in `rust-toolchain.toml`. Run cargo from the repository root; with
`--manifest-path` from elsewhere rustup picks the default toolchain instead.

## Commits

- Conventional Commits (`feat:`, `fix:`, `refactor:`, `docs:`, `test:`, …).
- No `Co-Authored-By` lines.
