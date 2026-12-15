# Changelog

## 0.1.0 — 2026-12-15

The first release as its own repository. It was extracted from
[wayfarer](https://github.com/getwtp/wayfarer), where it was written and tested,
with the crate, the `wts_*` ABI, the wasm build and the size gate moving
together and nothing else leaving.

- TLS 1.3 client for `wasm32-unknown-unknown`: X25519 and P-256/P-384 key
  exchange, AES-GCM and ChaCha20-Poly1305, certificate chain validation against
  `webpki-roots`, OCSP stapling.
- The `wts_*` ABI: one handle per connection, ciphertext in, plaintext out, so a
  host supplies randomness, a clock and a socket and nothing else.
- `wtls.wasm` under a 640 KiB budget, measured by `size.mjs`.

Consumed by the browser path at a pinned version: the release asset, not a
build from this tree.
