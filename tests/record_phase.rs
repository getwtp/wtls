//! The record layer's phase gate, and the edges around it: what a record may be
//! before the handshake has keys, what a `KeyUpdate` does to a healthy session,
//! what happens to data after a closure alert, and how much a peer can make the
//! client hold.
//!
//! The server here is written by hand and seals with keys derived from the
//! public schedule, so the handshake the client verifies is a real one — a real
//! certificate, a real CertificateVerify — and every record in these tests is
//! correctly authenticated while still being a record the protocol forbids. The
//! first case needs no keys at all: seven bytes and a relay are enough, which is
//! why it is the one that matters.

use std::sync::Arc;

use aes_gcm::aead::{generic_array::GenericArray, Aead, KeyInit, Payload};
use aes_gcm::Aes128Gcm;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::SigningKey;
use p256::pkcs8::DecodePrivateKey;
use x25519_dalek::{PublicKey, StaticSecret};

use wtls::keys::{self, Hash, TrafficKeys};
use wtls::record::{ALERT, APPLICATION, CHANGE_CIPHER_SPEC, HANDSHAKE};
use wtls::{Client, Config, Roots, Source, State, Suite};

/// The application queue's cap, as 0.1.3 documents it. Spelled here rather than
/// imported so the test states the number it is holding the client to.
const APP_QUEUE_CAP: usize = 8 * 1024 * 1024;

/// Zeros for randomness: a hand-written server has to know the ephemeral secret
/// and the session id the client will use. The clock is real, so a certificate's
/// validity window still means something.
struct Zeros;

impl Source for Zeros {
    fn fill(&self, buf: &mut [u8]) {
        buf.fill(0);
    }
    fn now_millis(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }
}

/// The server's certificate is the client's only trust anchor: the handshake in
/// this file passes certificate validation, which is what makes "the injection
/// survives a verified handshake" a claim about a verified handshake.
fn client_for(anchor: &[u8]) -> Client {
    Client::new(Config::new(
        "localhost",
        Arc::new(Zeros),
        Arc::new(Roots::from_certs([anchor.to_vec()]).unwrap()),
    ))
}

// -------------------------------------------------------------- byte helpers

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&[
        (body.len() >> 16) as u8,
        (body.len() >> 8) as u8,
        body.len() as u8,
    ]);
    out.extend_from_slice(body);
    out
}

/// A plaintext record: any outer type, any body, no keys at all.
fn plain_record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 0x03, 0x03];
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn server_hello(server_public: &[u8; 32]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(32);
    body.extend_from_slice(&[0u8; 32]);
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(0);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&43u16.to_be_bytes());
    extensions.extend_from_slice(&2u16.to_be_bytes());
    extensions.extend_from_slice(&[0x03, 0x04]);
    extensions.extend_from_slice(&51u16.to_be_bytes());
    extensions.extend_from_slice(&36u16.to_be_bytes());
    extensions.extend_from_slice(&0x001du16.to_be_bytes());
    extensions.extend_from_slice(&32u16.to_be_bytes());
    extensions.extend_from_slice(server_public);

    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    message(2, &body)
}

fn encrypted_extensions() -> Vec<u8> {
    let name = b"http/1.1";
    let mut list = vec![name.len() as u8];
    list.extend_from_slice(name);
    let mut alpn = Vec::new();
    alpn.extend_from_slice(&(list.len() as u16).to_be_bytes());
    alpn.extend_from_slice(&list);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&16u16.to_be_bytes());
    extensions.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&alpn);

    let mut body = Vec::new();
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    message(8, &body)
}

fn certificate_message(ders: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for der in ders {
        list.extend_from_slice(&[
            (der.len() >> 16) as u8,
            (der.len() >> 8) as u8,
            der.len() as u8,
        ]);
        list.extend_from_slice(der);
        list.extend_from_slice(&[0x00, 0x00]);
    }
    let mut body = vec![0x00];
    body.extend_from_slice(&[
        (list.len() >> 16) as u8,
        (list.len() >> 8) as u8,
        list.len() as u8,
    ]);
    body.extend_from_slice(&list);
    message(11, &body)
}

/// A self-signed leaf for `localhost`, and the key that signs its
/// CertificateVerify.
fn leaf() -> (Vec<u8>, SigningKey) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let der = cert.der().to_vec();
    let signing = SigningKey::from_pkcs8_der(&key.serialize_der()).unwrap();
    (der, signing)
}

// ------------------------------------------------------------------- the keys

/// The same schedule the client runs, worked from the public helpers: the
/// handshake secret is Extract(Derive-Secret(early), shared), and each traffic
/// secret is a Derive-Secret off it with the phase's label (RFC 8446 §7.1).
fn handshake_secret(shared: &[u8; 32], transcript: &[u8], label: &str) -> Hash {
    let early = keys::extract(&[0u8; 32], &[0u8; 32]);
    let derived = keys::derive_secret(&early, "derived", &keys::hash(&[]));
    let handshake = keys::extract(&derived, shared);
    keys::derive_secret(&handshake, label, &keys::hash(transcript))
}

fn application_secret(shared: &[u8; 32], transcript: &[u8], label: &str) -> Hash {
    let early = keys::extract(&[0u8; 32], &[0u8; 32]);
    let derived = keys::derive_secret(&early, "derived", &keys::hash(&[]));
    let handshake = keys::extract(&derived, shared);
    let derived = keys::derive_secret(&handshake, "derived", &keys::hash(&[]));
    let master = keys::extract(&derived, &[0u8; 32]);
    keys::derive_secret(&master, label, &keys::hash(transcript))
}

/// RFC 8446 §7.2: the next generation of a traffic secret.
fn next_secret(secret: &Hash) -> Hash {
    let mut out = Hash::default();
    keys::expand_label(secret, "traffic upd", &[], &mut out);
    out
}

fn keys_for(secret: &Hash) -> TrafficKeys {
    keys::derive_keys(secret, Suite::Aes128GcmSha256)
}

/// One protected record, sealed by hand so the test owns the sequence number.
fn seal(keys: &TrafficKeys, seq: u64, kind: u8, body: &[u8]) -> Vec<u8> {
    let mut inner = body.to_vec();
    inner.push(kind);
    let mut header = vec![APPLICATION, 0x03, 0x03];
    header.extend_from_slice(&((inner.len() + 16) as u16).to_be_bytes());
    let cipher = Aes128Gcm::new_from_slice(&keys.key).unwrap();
    let sealed = cipher
        .encrypt(
            GenericArray::from_slice(&keys.nonce(seq)),
            Payload {
                msg: &inner,
                aad: &header,
            },
        )
        .unwrap();
    header.extend_from_slice(&sealed);
    header
}

/// Opens one record the client wrote, at a known sequence number.
fn opened(keys: &TrafficKeys, seq: u64, record: &[u8]) -> (u8, Vec<u8>) {
    let cipher = Aes128Gcm::new_from_slice(&keys.key).unwrap();
    let plain = cipher
        .decrypt(
            GenericArray::from_slice(&keys.nonce(seq)),
            Payload {
                msg: &record[5..],
                aad: &record[..5],
            },
        )
        .expect("the record authenticates with the keys it was sent under");
    let (kind, body) = plain.split_last().unwrap();
    (*kind, body.to_vec())
}

// ------------------------------------------------------ the hand-written peer

struct Server {
    transcript: Vec<u8>,
    shared: [u8; 32],
    hs_secret: Hash,
    hs: TrafficKeys,
    hs_seq: u64,
    app_secret: Option<Hash>,
    app_seq: u64,
    hello: Vec<u8>,
}

impl Server {
    fn new(client: &mut Client) -> Server {
        let first = client.take_output();
        assert_eq!(
            first[0], HANDSHAKE,
            "the client's first record is a handshake"
        );
        let hello = first[5..].to_vec();

        let server_secret = StaticSecret::from([7u8; 32]);
        let shared = server_secret.diffie_hellman(&PublicKey::from(&StaticSecret::from([0u8; 32])));
        let reply = server_hello(&PublicKey::from(&server_secret).to_bytes());
        let mut transcript = hello;
        transcript.extend_from_slice(&reply);

        let shared = shared.to_bytes();
        let hs_secret = handshake_secret(&shared, &transcript, "s hs traffic");

        Server {
            transcript,
            shared,
            hs_secret,
            hs: keys_for(&hs_secret),
            hs_seq: 0,
            app_secret: None,
            app_seq: 0,
            hello: plain_record(HANDSHAKE, &reply),
        }
    }

    fn hello(&self) -> Vec<u8> {
        self.hello.clone()
    }

    fn seal_hs(&mut self, kind: u8, body: &[u8]) -> Vec<u8> {
        let record = seal(&self.hs, self.hs_seq, kind, body);
        self.hs_seq += 1;
        record
    }

    /// A handshake message, sealed, and folded into the transcript.
    fn sealed_message(&mut self, msg: &[u8]) -> Vec<u8> {
        self.transcript.extend_from_slice(msg);
        self.seal_hs(HANDSHAKE, msg)
    }

    fn certificate_verify(&mut self, signing: &SigningKey) -> Vec<u8> {
        // RFC 8446 §4.4.3: 64 spaces, the label, a zero, then the transcript.
        let mut content = vec![0x20u8; 64];
        content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        content.push(0);
        content.extend_from_slice(&keys::hash(&self.transcript));
        let signature: p256::ecdsa::Signature = signing.sign(&content);
        let msg = message(15, &{
            let mut body = Vec::new();
            body.extend_from_slice(&0x0403u16.to_be_bytes());
            body.extend_from_slice(&(signature.to_der().as_bytes().len() as u16).to_be_bytes());
            body.extend_from_slice(signature.to_der().as_bytes());
            body
        });
        self.sealed_message(&msg)
    }

    fn finish(&mut self) -> Vec<u8> {
        let mac = keys::finished(&self.hs_secret, &keys::hash(&self.transcript));
        let finished = message(20, &mac);
        self.transcript.extend_from_slice(&finished);
        self.app_secret = Some(application_secret(
            &self.shared,
            &self.transcript,
            "s ap traffic",
        ));
        self.seal_hs(HANDSHAKE, &finished)
    }

    fn app_secret(&self) -> Hash {
        self.app_secret.expect("finish first")
    }

    fn client_app_secret(&self) -> Hash {
        application_secret(&self.shared, &self.transcript, "c ap traffic")
    }

    /// Application data under the keys the server currently holds.
    fn seal(&mut self, kind: u8, body: &[u8]) -> Vec<u8> {
        let closed = seal(&keys_for(&self.app_secret()), self.app_seq, kind, body);
        self.app_seq += 1;
        closed
    }
}

/// Drives the client through a complete, verifiable handshake.
fn established() -> (Client, Server) {
    let (der, signing) = leaf();
    let mut client = client_for(&der);
    let mut server = Server::new(&mut client);

    client.feed(&server.hello()).unwrap();
    let ee = encrypted_extensions();
    client.feed(&server.sealed_message(&ee)).unwrap();
    let cert = certificate_message(&[der]);
    client.feed(&server.sealed_message(&cert)).unwrap();
    let cv = server.certificate_verify(&signing);
    client.feed(&cv).unwrap();
    let fin = server.finish();
    client.feed(&fin).unwrap();

    assert_eq!(client.state(), State::Established, "{:?}", client.error());
    assert!(
        !client.peer_chain().is_empty(),
        "the handshake above is one the verifier accepted"
    );
    // The client's own Finished is in its output queue; take it, so a test that
    // reads the queue afterwards is reading what it caused.
    let _ = client.take_output();
    (client, server)
}

// ------------------------------------------------- the phase gate, and its trap

/// The seven bytes in the release brief: an application-data record of "hi",
/// fed before anything but the ClientHello has been sent.
#[test]
fn an_application_record_before_the_server_hello_is_fatal() {
    let (der, _signing) = leaf();
    let mut client = client_for(&der);

    let error = client
        .feed(&[0x17, 0x03, 0x03, 0x00, 0x02, b'h', b'i'])
        .expect_err("an application record before the keys is a protocol error");
    assert_eq!(error.alert, 10, "unexpected_message, per RFC 8446 §5.1");
    assert_eq!(
        error.message,
        "application data before the handshake has keys"
    );
    assert_eq!(client.state(), State::Failed);
    assert_eq!(client.take_app(), b"", "nothing reaches the host");
}

/// The same bytes, and then a complete handshake behind them. A client that
/// delivered them would put them at the head of the response queue *after*
/// authenticating the server; a client that refuses them cannot be walked back
/// into a handshake either, because a fatal protocol error is final.
#[test]
fn injected_bytes_do_not_survive_a_verified_handshake() {
    let (der, signing) = leaf();
    let mut client = client_for(&der);

    let refusal = client
        .feed(&[0x17, 0x03, 0x03, 0x00, 0x02, b'h', b'i'])
        .expect_err("the injected record is refused");

    let mut server = Server::new(&mut client);
    let flight = {
        let mut flight = server.hello();
        flight.extend_from_slice(&server.sealed_message(&encrypted_extensions()));
        flight.extend_from_slice(&server.sealed_message(&certificate_message(&[der])));
        flight.extend_from_slice(&server.certificate_verify(&signing));
        flight.extend_from_slice(&server.finish());
        flight
    };
    assert_eq!(
        client.feed(&flight).unwrap_err(),
        refusal,
        "a failed client stays failed: the rest of the handshake cannot revive it"
    );
    assert_eq!(client.state(), State::Failed);
    assert_ne!(client.state(), State::Established);
    assert_eq!(client.take_app(), b"", "the injection is not in the queue");
}

/// The companion: the same harness with nothing injected completes, verifies the
/// certificate, and delivers the server's real bytes. Without this run the test
/// above could be passing because the handshake never worked.
#[test]
fn a_verified_handshake_without_injection_delivers_the_real_response() {
    let (mut client, mut server) = established();
    client
        .feed(&server.seal(APPLICATION, b"the real response"))
        .unwrap();
    assert_eq!(client.take_app(), b"the real response");
    assert_eq!(client.state(), State::Established);
}

/// What the host sees through the ABI: the feed is refused and the session is
/// failed, so a worker cannot read the injected bytes out even by accident.
#[test]
fn the_injected_record_is_refused_through_the_abi() {
    let injected = [0x17u8, 0x03, 0x03, 0x00, 0x02, b'h', b'i'];
    let handle = unsafe { wtls::abi::wts_new(b"localhost".as_ptr(), 9) };
    assert_ne!(handle, 0);
    let fed = unsafe { wtls::abi::wts_feed(handle, injected.as_ptr(), injected.len()) };
    assert_eq!(
        fed,
        wtls::abi::BAD_ARGUMENT,
        "the module refuses the record"
    );
    assert_eq!(wtls::abi::wts_state(handle), wtls::abi::FAILED);

    let out = wtls::abi::wts_alloc(256);
    let n = unsafe { wtls::abi::wts_read(handle, out, 256) };
    assert_eq!(n, 0, "there is nothing to read");
    wtls::abi::wts_free(handle);
    unsafe { wtls::abi::wts_dealloc(out, 256) };
}

/// #28. The same hole with volume: 32 MiB of plaintext application records used
/// to be retained with no error at all. The first record is now the last one.
#[test]
fn a_plaintext_flood_before_the_handshake_is_refused_at_the_first_record() {
    let (der, _signing) = leaf();
    let mut client = client_for(&der);
    let chunk = vec![0x41u8; 65535];
    let record = plain_record(APPLICATION, &chunk);

    let mut fed = 0usize;
    let mut refused_after = None;
    for n in 0..512 {
        match client.feed(&record) {
            Ok(()) => fed += chunk.len(),
            Err(error) => {
                refused_after = Some((n, error));
                break;
            }
        }
    }

    let (records_accepted, error) = refused_after.expect("the flood is refused");
    assert_eq!(
        records_accepted, 0,
        "nothing is buffered before the refusal"
    );
    assert_eq!(fed, 0);
    assert_eq!(error.alert, 10);
    assert_eq!(client.state(), State::Failed);
    assert_eq!(client.take_app().len(), 0, "the queue never grew");
}

/// #28's belt to the gate's braces: the application queue has a cap, and
/// reaching it is a failure rather than growth. Only a peer holding the keys can
/// get here, so this is the host falling behind, not a relay.
#[test]
fn an_application_queue_over_its_cap_is_fatal() {
    let (mut client, mut server) = established();
    let body = vec![0x42u8; 16384];

    let mut sent = 0usize;
    let mut error = None;
    while sent <= APP_QUEUE_CAP {
        let record = server.seal(APPLICATION, &body);
        if let Err(refusal) = client.feed(&record) {
            error = Some(refusal);
            break;
        }
        sent += body.len();
    }

    let error = error.expect("the queue does not grow past its cap");
    assert_eq!(error.alert, 80);
    assert_eq!(error.message, "the application queue is over its cap");
    assert_eq!(client.state(), State::Failed);
    assert_eq!(
        client.take_app().len(),
        APP_QUEUE_CAP,
        "the queue stops at the cap instead of growing with the peer"
    );
}

// ------------------------------------------------------------ RFC 8446 §6.1

/// #30. Data after the peer's close_notify is ignored, and a closed connection
/// stays closed rather than becoming a failed one.
#[test]
fn data_after_close_notify_is_ignored() {
    let (mut client, mut server) = established();
    client.feed(&server.seal(ALERT, &[1, 0])).unwrap();
    assert_eq!(client.state(), State::Closed);

    client
        .feed(&server.seal(APPLICATION, b"after close_notify"))
        .unwrap();
    assert_eq!(client.take_app(), b"", "ignored, never delivered");
    assert_eq!(client.state(), State::Closed);
}

/// A middlebox ChangeCipherSpec after the keys arrive is still legal and still
/// consumes no sequence number, which is the post-key path 0.1.2 had.
#[test]
fn a_change_cipher_spec_after_the_keys_does_not_disturb_the_records() {
    let (mut client, mut server) = established();
    client
        .feed(&plain_record(CHANGE_CIPHER_SPEC, &[0x01]))
        .unwrap();
    client
        .feed(&server.seal(APPLICATION, b"still sealed"))
        .unwrap();
    assert_eq!(client.take_app(), b"still sealed");
    assert_eq!(client.state(), State::Established);
}

// ------------------------------------------------------------ RFC 8446 §4.6.3

/// #31. A server that rotates its keys is doing what servers do. The client
/// advances its read keys and keeps the session.
#[test]
fn a_key_update_rotates_the_read_keys_and_the_session_survives() {
    let (mut client, mut server) = established();
    let update = server.seal(HANDSHAKE, &message(24, &[0]));
    client.feed(&update).unwrap();
    assert_eq!(client.state(), State::Established, "{:?}", client.error());
    assert_eq!(client.take_app(), b"");

    let next = next_secret(&server.app_secret());
    let rotated = seal(&keys_for(&next), 0, APPLICATION, b"the new generation");
    client.feed(&rotated).unwrap();
    assert_eq!(client.take_app(), b"the new generation");
    assert_eq!(client.state(), State::Established);
}

/// The client's own write keys advance when it answers a KeyUpdate with
/// `update_requested`, and the answer is sent under the keys in use at the time.
#[test]
fn a_key_update_that_asks_for_one_is_answered_under_the_current_keys() {
    let (mut client, mut server) = established();
    let client_secret = server.client_app_secret();

    let update = server.seal(HANDSHAKE, &message(24, &[1]));
    client.feed(&update).unwrap();
    assert_eq!(client.state(), State::Established, "{:?}", client.error());

    let answer = client.take_output();
    assert_eq!(
        opened(&keys_for(&client_secret), 0, &answer),
        (HANDSHAKE, message(24, &[0])),
        "a KeyUpdate with request_update set is answered with one that sets it clear"
    );

    client.write(b"a request").unwrap();
    let written = client.take_output();
    assert_eq!(
        opened(&keys_for(&next_secret(&client_secret)), 0, &written),
        (APPLICATION, b"a request".to_vec()),
        "the next record is under the next generation"
    );
}

/// KeyUpdate is post-handshake: before the server's Finished there are no
/// application keys to rotate, and guessing is worse than refusing.
#[test]
fn a_key_update_before_the_handshake_finishes_is_refused() {
    let (der, _signing) = leaf();
    let mut client = client_for(&der);
    let mut server = Server::new(&mut client);
    client.feed(&server.hello()).unwrap();
    let ee = encrypted_extensions();
    client.feed(&server.sealed_message(&ee)).unwrap();

    let update = server.seal_hs(HANDSHAKE, &message(24, &[0]));
    let error = client.feed(&update).expect_err("KeyUpdate out of order");
    assert_eq!(error.message, "KeyUpdate before the handshake finished");
    assert_eq!(client.state(), State::Failed);

    let cert = certificate_message(&[der]);
    assert!(client.feed(&server.sealed_message(&cert)).is_err());
}
