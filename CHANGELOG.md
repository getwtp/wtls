# Changelog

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
