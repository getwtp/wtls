//! The handshake, in order (OLI-112).
//!
//! A hand-written server sends whatever messages the test chooses, using only
//! wtls's public API, and the client has to refuse every handshake that reaches
//! Finished without authenticating the peer: no Certificate at all, a chain
//! with no CertificateVerify, and the messages RFC 8446 §4.4 fixes the order of
//! arriving out of order. Each violation has its own error so a host can tell
//! them apart.

use std::sync::Arc;

use wtls::keys::{hash, Schedule};
use wtls::record::{Records, HANDSHAKE};
use wtls::{Client, Config, Roots, Source, State, Suite};

struct Zeros;

impl Source for Zeros {
    fn fill(&self, buf: &mut [u8]) {
        buf.fill(0);
    }
    fn now_millis(&self) -> u64 {
        1_797_350_400_000
    }
}

fn self_signed(name: &str) -> Vec<u8> {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    params.self_signed(&key).unwrap().der().to_vec()
}

fn client(anchor: &[u8]) -> Client {
    Client::new(Config::new(
        "localhost",
        Arc::new(Zeros),
        Arc::new(Roots::from_certs([anchor.to_vec()]).unwrap()),
    ))
}

/// A TLS 1.3 ServerHello: 0x0303, a fixed random (not a HelloRetryRequest), the
/// session id the client sent, AES-128-GCM, and the server's X25519 share.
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

fn cleartext(msg: &[u8]) -> Vec<u8> {
    let mut out = vec![22, 0x03, 0x03];
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(msg);
    out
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

/// Drives the client through a handshake the test writes itself, with whatever
/// messages the caller chooses between ServerHello and Finished.
fn drive(client: &mut Client, between: Vec<Vec<u8>>) -> Vec<u8> {
    let hello = client.take_output();
    assert_eq!(hello[5], 1, "the client's first message is a ClientHello");
    let hello_message = hello[5..].to_vec();

    let server_secret = x25519_dalek::StaticSecret::from([7u8; 32]);
    let server_public = x25519_dalek::PublicKey::from(&server_secret);
    let client_secret = x25519_dalek::StaticSecret::from([0u8; 32]);
    let client_public = x25519_dalek::PublicKey::from(&client_secret);
    let shared = server_secret.diffie_hellman(&client_public);

    let hello_reply = server_hello(&server_public.to_bytes());
    let mut transcript = [hello_message, hello_reply.clone()].concat();

    let mut schedule = Schedule::new();
    let (_, server_keys) = schedule.handshake(
        shared.as_bytes(),
        &hash(&transcript),
        Suite::Aes128GcmSha256,
    );
    let mut records = Records::new();
    records.install_write(server_keys);

    let mut out = cleartext(&hello_reply);
    for msg in between {
        records.seal(HANDSHAKE, &msg, &mut out).unwrap();
        transcript.extend_from_slice(&msg);
    }

    let finished = message(20, &schedule.server_finished(&hash(&transcript)));
    records.seal(HANDSHAKE, &finished, &mut out).unwrap();
    out
}

/// Feeds the whole handshake and asserts the client refused it with exactly one
/// error: the alert it sends, and the reason it keeps for the host.
fn refused(client: &mut Client, bytes: &[u8], alert: u8, message: &str) {
    let error = client
        .feed(bytes)
        .expect_err("the handshake must not establish");
    assert_eq!(error.alert, alert, "{error:?}");
    assert_eq!(error.message, message, "{error:?}");
    assert_eq!(client.state(), State::Failed);
    assert_eq!(client.error(), Some(&error));
}

/// Finding 1: no Certificate message at all. The verifier is never called, so
/// neither the chain nor the hostname is ever checked. The client must refuse
/// the Finished that arrives with no certificate.
#[test]
fn a_server_that_omits_the_certificate_message_is_refused() {
    let anchor = self_signed("a root the server never mentions");
    let mut client = client(&anchor);

    let bytes = drive(&mut client, vec![encrypted_extensions()]);
    refused(&mut client, &bytes, 116, "the server sent no certificate");
    assert!(client.peer_chain().is_empty());
}

/// Finding 2: a chain is sent and the chain passes, but CertificateVerify is
/// omitted. Nothing proves the peer holds the leaf key, so a copied public
/// certificate would be enough. The client must refuse the Finished.
#[test]
fn a_server_that_omits_certificate_verify_is_refused() {
    let leaf = self_signed("localhost");
    let mut client = client(&leaf);

    let bytes = drive(
        &mut client,
        vec![
            encrypted_extensions(),
            certificate_message(std::slice::from_ref(&leaf)),
        ],
    );
    refused(
        &mut client,
        &bytes,
        40,
        "the server sent no CertificateVerify",
    );
    assert_eq!(client.peer_chain().len(), 1);
}

/// A CertificateVerify with no certificate before it is its own error, not a
/// signature failure: there is no key to check the signature with.
#[test]
fn a_certificate_verify_before_a_certificate_is_refused() {
    let anchor = self_signed("a root the server never mentions");
    let mut client = client(&anchor);

    let bytes = drive(&mut client, vec![encrypted_extensions(), message(15, &[])]);
    refused(
        &mut client,
        &bytes,
        47,
        "CertificateVerify before a certificate",
    );
}

/// Every message has exactly one place in the order. A second EncryptedExtensions
/// is not a message the server may send, whatever it contains.
#[test]
fn a_second_encrypted_extensions_is_refused() {
    let anchor = self_signed("a root the server never mentions");
    let mut client = client(&anchor);

    let bytes = drive(
        &mut client,
        vec![encrypted_extensions(), encrypted_extensions()],
    );
    refused(&mut client, &bytes, 10, "EncryptedExtensions out of order");
}

/// A second ServerHello would re-derive the handshake keys mid-handshake. The
/// client refuses it before it parses anything.
#[test]
fn a_second_server_hello_is_refused() {
    let anchor = self_signed("a root the server never mentions");
    let mut client = client(&anchor);

    let bytes = drive(&mut client, vec![encrypted_extensions(), message(2, &[])]);
    refused(&mut client, &bytes, 10, "ServerHello out of order");
}

/// A second Certificate after the first would replace the chain the
/// CertificateVerify is about to be checked against; it is refused.
#[test]
fn a_second_certificate_is_refused() {
    let leaf = self_signed("localhost");
    let mut client = client(&leaf);

    let bytes = drive(
        &mut client,
        vec![
            encrypted_extensions(),
            certificate_message(std::slice::from_ref(&leaf)),
            certificate_message(std::slice::from_ref(&leaf)),
        ],
    );
    refused(&mut client, &bytes, 10, "Certificate out of order");
}

/// Finished before EncryptedExtensions never authenticated anything, and says
/// so with the missing-certificate error rather than a message-order one: the
/// peer claimed to be done without ever presenting an identity.
#[test]
fn finished_before_any_certificate_is_refused() {
    let anchor = self_signed("a root the server never mentions");
    let mut client = client(&anchor);

    let bytes = drive(&mut client, vec![]);
    refused(&mut client, &bytes, 116, "the server sent no certificate");
}

/// NewSessionTicket is post-handshake. Before the server's Finished there is no
/// connection for it to be a ticket for.
#[test]
fn a_new_session_ticket_before_finished_is_refused() {
    let anchor = self_signed("a root the server never mentions");
    let mut client = client(&anchor);

    let bytes = drive(&mut client, vec![encrypted_extensions(), message(4, &[])]);
    refused(&mut client, &bytes, 10, "NewSessionTicket out of order");
}

/// A failed handshake is final. Without this guard, ciphertext that arrived
/// after the abort kept being processed, so a later well-ordered Certificate,
/// CertificateVerify and Finished could move a client whose host had already
/// been told it failed into Established.
#[test]
fn a_failed_handshake_cannot_be_resumed_by_more_input() {
    let anchor = self_signed("a root the server never mentions");
    let mut client = client(&anchor);

    let bytes = drive(&mut client, vec![encrypted_extensions()]);
    let error = client.feed(&bytes).unwrap_err();
    assert_eq!(error.alert, 116);

    let again = client
        .feed(&[])
        .expect_err("a failed client must not accept more input");
    assert_eq!(again.alert, 116);
    assert_eq!(client.state(), State::Failed);
}
