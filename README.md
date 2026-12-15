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
`pathLenConstraint`, revocation (CRL and OCSP are not consulted), name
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

## Not wired yet

There is no `wts_*` ABI and no worker integration, so no page loads over TLS
today. That is the next commit: the C ABI in the translator's shape, the worker
channel that carries TLS over a WTP stream, and `https://example.com/` in the
headless-browser test.
