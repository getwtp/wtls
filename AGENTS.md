# AGENTS.md

Instructions for anyone working in this repository.

## What this is

`wtls` is TLS 1.3 for `wasm32-unknown-unknown`, written here over RustCrypto
primitives. It exists because `rustls` with `ring` does not compile for wasm
without pulling wasm-bindgen glue into an artifact that has no build step.

It knows nothing about proxies, WebSockets, HTTP or Wayfarer. A host supplies a
socket, randomness and a clock; the crate supplies the handshake, the records,
chain validation and the `wts_*` ABI. That independence is the whole point: it
is the one piece of the proxy that someone else can use without taking the
proxy.

## Commands

```sh
cargo test                       # handshake, records, chain, OCSP, ABI
cargo clippy --all-targets       # must be clean; clippy::all is denied
cargo fmt --check
cargo build --release --target wasm32-unknown-unknown
node size.mjs                    # the wasm against its 640 KiB budget
node tools/wasm-names.mjs emit target/wasm32-unknown-unknown/release/wtls.wasm dist/wtls.wasm dist/wtls.names.json
node tools/wasm-names.mjs probe dist/wtls.wasm dist/wtls.names.json --call wts_dealloc --args 268435440,16
```

`rustls` is a dev-dependency and only a test oracle: it is the server the tests
talk to, never the client this crate ships.

## Rules

1. **Tests are part of the change.** A behaviour without a test in the same
   commit is not done. Name the test for the behaviour, not the function.
2. **No new dependency on the data path without a reason recorded in the
   commit.** The wasm is downloaded by a browser tab on a slow link; every
   dependency is bytes.
3. **The size gate is a decision, not a measurement.** Changing the budget in
   `size.mjs` is a commit that says why.
4. **The ABI is a contract.** `wts_*` is consumed by hosts written in other
   languages; adding a function is fine, changing or removing one is a breaking
   change and a major version.
5. **Commits**: imperative subject under ~70 characters, body explains why,
   always pushed. Tags `v*` publish `wtls.wasm` as a release asset, which is
   what consumers pin.
6. **A release names its functions and its compiler.** `wtls.names.json` ships
   beside `wtls.wasm`, and the release body carries the `rustc -Vv`, the
   toolchain in force, the flags and every asset's sha256. A trap names an index
   the binary cannot resolve, and a binary whose compiler is unrecorded cannot
   be rebuilt; both make a release unanswerable. The compiler is
   `rust-toolchain.toml`'s pin, never the runner's default: moving it is a
   commit that says which release was built with the new one, and README.md
   carries the commands that rebuild the published asset.
