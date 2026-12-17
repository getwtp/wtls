# Changelog

## 0.1.2 — 2026-12-17

A patch release, and the second to carry a security fix: the client could reach
`Established` with a server it never authenticated, because a server that sent
no certificate, or a chain with no proof of the leaf key, was believed. The rest
is `pathLenConstraint` being read rather than assumed.

### Security

- A server that sends no `Certificate`, or sends a chain and omits
  `CertificateVerify`, can no longer reach `Established`. Every handshake message
  was dispatched the moment it arrived and the server's `Finished` was accepted
  on the strength of a set suite alone, so a server could send `ServerHello`,
  `EncryptedExtensions` and `Finished`, never a certificate, and the verifier was
  never called — neither the chain nor the hostname was checked — while a copied
  public certificate with no `CertificateVerify` established the same way. The
  server's half of the handshake is now an explicit order: `ServerHello`, then
  `EncryptedExtensions`, then `Certificate`, which the verifier must accept, then
  `CertificateVerify`, whose signature must verify, then `Finished`, and nothing
  else. Each violation is fatal with its own alert, so a host can tell them
  apart: a missing `Certificate` is `116`, a missing `CertificateVerify` is `40`,
  a `CertificateVerify` before any certificate is `47`, and a message out of
  order or repeated is `10`.
- A client that had entered a fatal state can no longer be walked back to
  `Established`. It used to accept input after it had failed, so a later,
  well-ordered run of messages moved `Failed` to `Established`; a failed client
  now refuses further input and keeps the reason it failed.

### Fixed

- `pathLenConstraint` is enforced in `check_issuer`. The issuer had to be a CA,
  but how much authority that CA had been given was never read: a CA issued with
  `pathLenConstraint = 0` could sign another CA and every leaf below that sub-CA
  verified, which RFC 5280 §6.1.4(i) forbids and every browser refuses. The
  issuer now counts the non-self-issued intermediate certificates between it and
  the leaf and refuses a chain longer than the constraint allows.

The OLI-112 reproducers are in `tests/handshake_order.rs`: the two handshakes
that reached `Established` must now fail, each with the error it produces.
OLI-113's is in `tests/chain.rs`, beside the two chains at and below the limit
that must keep verifying, so the check cannot pass by refusing everything. Both
came in with getwtp/wtls#22.

The `wts_*` ABI did not change: no export was added, removed or re-signed, and
nothing a host passes in means something new.

## 0.1.1 — 2026-12-15

A patch release, and the first one to carry a security fix: an OCSP staple was
believed from a certificate the trust anchor never authorised. The rest is the
handshake refusing what RFC 8446 says to refuse, one revoked staple that was
dropped, and a client that now tells the peer why it gave up.

### Security

- A delegated OCSP responder is believed only when the issuer's signature over
  its certificate verifies. The delegation used to be accepted on the issuer
  field's name alone, and a distinguished name is public: mint a CA carrying the
  real CA's exact DN, issue a responder certificate from it, mark it for OCSP
  signing, and a staple saying "good" about a revoked leaf was believed — the
  server chose whether revocation applied to it. The delegation now requires the
  issuer's name, the issuer's signature over the responder certificate,
  `id-kp-OCSPSigning`, a certificate that is not a CA, a `keyUsage` that allows
  `digitalSignature` when one is present, and a validity window around the clock;
  the staple's own signature is then checked with whichever key was selected.
  The WAYF-15 probe, before and after:

  ```
  ACCEPTED: a staple signed by a key the CA never authorised reads as Good
  refused: the response signature did not verify
  ```

### Fixed

- A `ServerHello` is refused for the five things RFC 8446 says a client must
  refuse, none of which were checked: a `legacy_session_id_echo` that is not the
  id the `ClientHello` sent (`illegal_parameter`), a
  `legacy_compression_method` that is not `0`, a `legacy_version` that is not
  `0x0303`, an extension type that appears twice, and an extension the client
  never offered (`unsupported_extension`). The extension block is walked by one
  helper that knows which types a message may carry, so `EncryptedExtensions`
  gets the same allowlist.
- `EncryptedExtensions` is parsed instead of being folded into the transcript and
  ignored, and the ALPN protocol the server selected has to be one this client
  offered — `http/1.1` — or the handshake ends with `no_application_protocol`. A
  server that selected `h2`, or selected nothing, used to be accepted and the
  caller went on writing HTTP/1.1 into a stream the peer parsed as something
  else. `Client::alpn` reports what was settled on.
- A revoked staple is honoured on a single-certificate chain. `check_revocation`
  needed the issuer to be the second certificate in the presented path, which is
  the shape a chain has whenever the issuer is a trust anchor: the server sent
  its leaf, the staple said "revoked", the answer was dropped, and the handshake
  completed. The issuer is now whatever the verifier actually used, either the
  next certificate on the path or the anchor that signed the last one.
- `Records::seal` is all or nothing. `aead_seal` swallowed the AEAD's error, so a
  failed seal put an empty ciphertext behind a header announcing `len + 16`
  bytes, advanced the sequence number, and reported nothing; the one case that
  reached it — a traffic key of the wrong length — trapped inside the record
  layer. The record is now framed into a scratch buffer under a scratch sequence
  number and `out` and `seq` are touched only once every chunk has sealed, so a
  failure writes nothing on the wire, spends no sequence number and returns the
  reason — which `Client::write`, `Client::close` and the Finished send turn into
  a `Failed` connection.
- `Client::abort` puts a fatal alert on the wire. Every abort used to record the
  reason and stop, so the peer saw a stream that simply ended and could not tell
  a refused chain from a dropped connection. There is now one abort path, firing
  only on the transition and never in answer to an alert the peer sent: it sets
  `Failed`, keeps the reason, and seals the alert with the error's own
  description — protected once the handshake has keys, in the clear before that,
  at the `0x0303` record version RFC 8446 §5.1 asks for. The descriptions the
  eight aborting conditions carry were audited against §6.2 one at a time.
- An all-zero X25519 shared secret is refused with `illegal_parameter` (47), as
  RFC 8446 §7.4.2 requires and RFC 7748 §6.1 explains: eight low-order points
  send every scalar multiple to zero, so a peer choosing one contributes no
  secret and every traffic key derived afterwards is a constant. The check sits
  where the one `diffie_hellman` call is made, before any key is derived.
- A leaf whose own key is P-384 completes a handshake. `ecdsa_secp384r1_sha384`
  was reachable only as a CA signature, so a site that signed with P-384 was
  refused with "server signed with a scheme we did not offer" — after paying for
  a verifier the wasm already carries. It is now offered and accepted, which is
  an offer and a match arm, not a new dependency.
- The IP-address branch of the host check has tests: the address the leaf names
  is accepted, another address in the same subnet is refused, a v6 host does not
  match a v4 SAN and the reverse, and a leaf whose SANs are all DNS names is
  refused when the host is an address. That branch is silent in both directions,
  which is why it needed a test in the file whose header says every rule that
  stops being enforced should make one fail.

The `wts_*` ABI did not change: no export was added, removed or re-signed, and
nothing a host passes in means something new.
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
