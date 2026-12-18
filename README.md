# wtls

TLS 1.3 for the browser path, written here rather than linked.

```sh
cd wtls && cargo test && cargo clippy --all-targets && cargo fmt --check
cd wtls && cargo build --release --target wasm32-unknown-unknown
```

## Why from scratch

The relay never sees plaintext: the handshake and every record happen above
WTP, in the client. `client/` gets that from `rustls`, which is the right choice
for a native binary. The browser path cannot:

- `rustls` with `ring` **does not compile for `wasm32-unknown-unknown`**. `ring`
  leaves `SecureRandom` unimplemented on wasm and `UnixTime::now()` has no clock
  to read; enabling ring's wasm feature instead compiles but makes the module
  import **wasm-bindgen** glue, which means running the `wasm-bindgen` CLI over
  an artifact that currently needs no build step.
- The pure-Rust providers that exist are pre-release (`rustls-rustcrypto` is
  `0.1.0-pre.0`), and one fork in that family advertises a fix for a real TLS
  vulnerability. That is not a dependency to put in a proxy's TLS path by
  convenience.

So the protocol is here, over RustCrypto primitives: SHA-256, HKDF, AES-128-GCM,
ChaCha20-Poly1305, X25519, and ECDSA/RSA-PSS/Ed25519 verification. All pure
Rust, no C toolchain, no JavaScript glue, and the ClientHello is ours — which is
the fingerprint work `docs/v2-plan.md` §B4 was going to need anyway.

## What is implemented

TLS 1.3 client only, one version and one code path.

| Piece | State |
|---|---|
| ClientHello, ServerHello, EncryptedExtensions | done |
| Key schedule (HKDF-Expand-Label, traffic secrets) | done |
| Record layer (AEAD, sequence numbers, inner type) | done |
| Certificate, CertificateVerify, Finished | done |
| Application data both directions | done |
| Two cipher suites, X25519 key exchange, ALPN `http/1.1` | done |
| Chain validation against `webpki-roots` | done: name match, expiry, CA checks, path to an anchor |
| HelloRetryRequest | refused with a clear error: one group is offered |
| TLS 1.2, resumption, 0-RTT, renegotiation | out of scope |

## What the chain check enforces

One linear path, the one the server sent: no AIA fetching, no alternate paths, no
cross-signing. Within that:

- the leaf names the host (DNS SANs with one-label wildcards, and IP SANs when
  the host is an address);
- every certificate in the path is valid at the host's clock, not the network's;
- every issuer says `basicConstraints: CA` and, if it carries a `keyUsage`,
  allows certificate signing;
- every signature verifies — RSA PKCS#1 v1.5 with SHA-256/384/512, RSA-PSS with
  SHA-256, ECDSA P-256 and P-384, Ed25519;
- the path ends at an anchor in the store, by exact subject bytes, or the server
  sent a root whose subject and key both match one we already trust.

Not enforced, and worth saying out loud rather than implying coverage:
`pathLenConstraint`, revocation (a stapled OCSP response is checked, see below), name
constraints, and IP-address pinning of a root. A chain that needs any of those
fails safe — it is refused — but a chain that violates them would be accepted.
That list is the honest boundary of this verifier today.

## The oracle

`rustls` is a **dev-dependency** here and nowhere else. It runs a server in the
test process, and the client handshakes against it, exchanges a request and a
response, and survives records split into single bytes. A hand-written client
that only talks to itself proves nothing; the point of the dev-dependency is
that a second implementation disagrees with ours when ours is wrong.

## Shape

Same rule as the translator: the host owns time, randomness and I/O.

```rust
let mut client = Client::new(Config::new("example.com", source, verifier));
while client.state() == State::Handshaking {
    let out = client.take_output();      // send these bytes
    client.feed(&received)?;             // ciphertext from the peer
}
client.write(b"GET / HTTP/1.1\r\n\r\n")?;
```

`Source` supplies randomness and the clock: the OS in a test, JavaScript in the
browser. Nothing here reads a clock, a socket, or an environment variable.

## The ABI, and the worker

`wtls` compiles to `wtls.wasm` and the service worker drives it through the same
shape the translator uses: integers and pointers into linear memory, nothing
else. The host allocates a buffer, takes ciphertext, feeds ciphertext, and reads
plaintext; the module never touches a socket, a clock or a random source of its
own.

| Export | What it does |
|---|---|
| `wts_alloc(len)` / `wts_dealloc(ptr, len)` | a buffer in the module's memory |
| `wts_new(host_ptr, host_len)` | a session, or `0` when the host is unusable |
| `wts_state(handle)` | `0` handshaking, `1` established, `2` closed, `3` failed |
| `wts_take(handle, out, cap)` | ciphertext to send; never truncates a record |
| `wts_feed(handle, ptr, len)` | ciphertext from the peer |
| `wts_write(handle, ptr, len)` | plaintext to send |
| `wts_read(handle, out, cap)` | plaintext received |
| `wts_close(handle)` | send a `close_notify` |
| `wts_error(handle, out, cap)` | why it failed, as UTF-8 |
| `wts_free(handle)` | forget the session |

Two imports come back the other way, because randomness and time belong to the
host: `env.wts_random(ptr, len)` fills the buffer (`0` on success) and
`env.wts_now_millis()` is the clock the certificate dates are checked against.

`browser/channel.js` is the other half: a `plainChannel` carries bytes straight
over a WTP stream, and a `secureChannel` wraps the same stream in a `Tls`
session. The worker speaks to a channel, so a page over `https://` and a page
over `http://` take the same path through it, and `node browser/test.mjs` loads
a real `https://example.com/` to prove it.

## Size

`wtls.wasm` is **596 KiB** (610,803 bytes) built with the release profile in
[Cargo.toml](Cargo.toml): `opt-level = "z"`, fat LTO, one codegen unit, abort
panics, stripped. Without that profile the same code is 879,928 bytes, so the
profile buys 31% of the budget for nothing.

The Mozilla root store is 52 KiB of what is left, 112 anchors. The code is
the verifiers: the single biggest item is P-384, over 100 KiB of fiat arithmetic
for the field and the scalar, then P-256, RSA PKCS#1 and PSS, Ed25519, and the
DER and X.509 parsers underneath them. The store's share is measured by building
with it stubbed out; the rest by `twiggy top` on a build that keeps its names.

P-384 is the obvious lever if the budget ever tightens, at the cost of refusing a
chain signed by a P-384 CA with a clear error instead of verifying it. That is a
scope decision, not a size one, so it stays.

`node browser/size.mjs` fails the browser job when the wasm grows past
**640 KiB**. The number is a decision: raising it is a commit that says why.

## Rebuilding a release

The compiler is pinned in [rust-toolchain.toml](rust-toolchain.toml): rustup
installs that version, `clippy`, `rustfmt` and `wasm32-unknown-unknown` on the
first `cargo` command, and CI refuses to build on any other. `v0.1.3` is
**629,595 bytes**, sha256
`1ca35446013a93c68e4991257422bedbe7a9d4f22d297d96659079b4b27f09b6`, and three
commands at the tag rebuild it:

```sh
git checkout v0.1.3 && git checkout main -- tools/wasm-names.mjs   # this tag predates the map tool
CARGO_HOME=/home/runner/.cargo RUSTFLAGS="-C link-arg=--keep-section=name" cargo build --release --target wasm32-unknown-unknown
node tools/wasm-names.mjs emit target/wasm32-unknown-unknown/release/wtls.wasm dist/wtls.wasm dist/wtls.names.json && sha256sum dist/wtls.wasm
```

`sha256sum` must print the digest above. The inputs that decide the bytes, each
one measured by changing it alone:

- **rustc 1.100.1**, the pin and the `rustc -Vv` in every release body. Any
  other compiler is a different module.
- **target and profile**: `wasm32-unknown-unknown` and `Cargo.toml`'s
  `[profile.release]`. `--keep-section=name` does not change the code — it keeps
  the name section so the map can be read out of the linker's output, and `emit`
  removes it again, which is why the published bytes are the profile's own
  stripped build.
- **host** `x86_64-unknown-linux-gnu`: the same rustc on Windows embeds
  `\`-separated source paths in panic messages where this module has `/`, which
  is 627,230 bytes and a different digest.
- **`CARGO_HOME=/home/runner/.cargo`**: the module carries the absolute path its
  dependencies were compiled from, in their panic messages, so the registry has
  to sit where CI's does. With it set, the rebuild reproduces the asset from any
  working directory; without it the module is 480 bytes smaller.

## Reading a trap

A trap thrown by the released module names an index and stops there, because
the module is stripped:

    RuntimeError: unreachable at wasm://wasm/00266d6e:wasm-function[1701]

Every release publishes `wtls.names.json` beside `wtls.wasm`: the function
index to symbol mapping of the build that produced those exact bytes.

```sh
node tools/wasm-names.mjs resolve wtls.names.json 1701
```

The map is only valid for the module it was taken from. Function indices move
when the compiler, the flags or the crate's own code move, so a map from
another build is not approximately right, it is wrong: `probe` refuses a map
whose `sha256` is not the module's. The release job proves the mechanism on
every tag by trapping `wts_dealloc` on purpose and resolving the frames the
runtime reports.

The section is not shipped inside the binary: measured on this crate it is
**243.8 KiB of a 612.5 KiB module**, 40% of it, against the 640 KiB budget. The
build is made with `RUSTFLAGS=-C link-arg=--keep-section=name`, the map is read
out of the linker's output, and the section is then removed, which leaves the
published bytes identical to the profile's own stripped build — same sha256,
measured, because keeping the section at link time does not change the code.

Names are the symbols the linker emitted: plain for the `wts_*` ABI, Rust v0
mangled for generic and monomorphised code, which `rustfilt` demangles.

## Revocation

The client asks for a stapled OCSP response — `status_request` in the
ClientHello — and reads it when the server sends one.

- A response that says **revoked** fails the handshake.
- A response that says good passes, and so does one that cannot be acted on: a
  bad signature, an expired `nextUpdate`, a serial that is not the leaf's, an
  unknown status, or a responder certificate the issuer did not mark for OCSP
  signing. That is the browsers' policy — a staple you cannot use is no worse
  than no staple — and it keeps a broken staple from breaking a site that would
  otherwise load.
- **No staple means no check.** Fetching a CRL or asking a CA directly would
  mean a second connection from a proxy, which is not what this is, so a server
  that staples nothing is trusted until its certificate expires.

The responder's signature is the whole of the trust: it is checked with the
issuer's key, or with a delegated responder certificate the issuer signed that
carries the OCSP-signing usage. `tests/ocsp.rs` encodes the DER a CA would send,
including the delegated-responder case, and `example.com` staples a real one
that this reads as good.
