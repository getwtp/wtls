//! The handshake, proven against a real TLS server before a browser sees it.
//!
//! `rustls` is a dev-dependency here and nowhere else: it is the oracle, not the
//! implementation. A hand-written client that only talks to itself proves
//! nothing about whether it can talk to the world.
//!
//! The client pins the server's own certificate as its trust anchor, which is
//! the same path a browser takes with the Mozilla store: a chain has to end at
//! a root we were given, and `AcceptAny` does not exist.

use std::io::Write;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection};

use wtls::{Client, Config, Roots, Source, State};

/// The OS is the source in a test: nothing here runs in a browser.
struct Os;

impl Source for Os {
    fn fill(&self, buf: &mut [u8]) {
        let mut at = 0;
        let mut counter = 0u64;
        while at < buf.len() {
            counter = counter.wrapping_add(1);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64;
            let bytes = (nanos ^ counter.rotate_left(17)).to_le_bytes();
            let n = (buf.len() - at).min(bytes.len());
            buf[at..at + n].copy_from_slice(&bytes[..n]);
            at += n;
        }
    }

    fn now_millis(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }
}

fn provider() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// A server with its own certificate, and that certificate's DER. Every server
/// here negotiates `http/1.1`, which is the only protocol this client speaks.
fn certified() -> (ServerConnection, Vec<u8>) {
    certified_offering(&["http/1.1"])
}

fn certified_offering(alpn: &[&str]) -> (ServerConnection, Vec<u8>) {
    provider();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = cert.cert.der().to_vec();
    let key = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    #[allow(deprecated)]
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(der.clone())], key)
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|name| name.as_bytes().to_vec()).collect();
    (ServerConnection::new(Arc::new(config)).unwrap(), der)
}

fn unrelated_root() -> Vec<u8> {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "a root nobody sent");
    let key = KeyPair::generate().unwrap();
    params.self_signed(&key).unwrap().der().to_vec()
}

fn client_trusting(anchor: &[u8]) -> Client {
    let roots = Roots::from_certs([anchor.to_vec()]).unwrap();
    Client::new(Config::new("localhost", Arc::new(Os), Arc::new(roots)))
}

/// A client whose randomness is zeros, so a test that writes its own
/// ServerHello knows the session id it has to echo.
struct Zeros;

impl Source for Zeros {
    fn fill(&self, buf: &mut [u8]) {
        buf.fill(0);
    }

    fn now_millis(&self) -> u64 {
        Os.now_millis()
    }
}

const SESSION_ID: [u8; 32] = [0u8; 32];

/// A client to hand a hand-written ServerHello, and the server it will never
/// get far enough to talk to.
fn zeroed() -> (Client, ServerConnection) {
    let (server, anchor) = certified();
    let roots = Roots::from_certs([anchor]).unwrap();
    let client = Client::new(Config::new("localhost", Arc::new(Zeros), Arc::new(roots)));
    (client, server)
}

fn pair() -> (Client, ServerConnection) {
    let (server, anchor) = certified();
    (client_trusting(&anchor), server)
}

/// A ServerHello as a server could send it, in the clear, with whatever key
/// share and version the test wants.
fn server_hello(version: u16, key_share: &[u8]) -> Vec<u8> {
    server_hello_with(
        0x0303,
        &SESSION_ID,
        0,
        &[
            (43, version.to_be_bytes().to_vec()),
            (51, key_share_message(key_share)),
        ],
    )
}

fn key_share_message(key_share: &[u8]) -> Vec<u8> {
    let mut data = Vec::from([0x00, 0x1d]);
    data.extend_from_slice(&(key_share.len() as u16).to_be_bytes());
    data.extend_from_slice(key_share);
    data
}

/// A ServerHello built from the fields a server chooses: the legacy version,
/// the session id it echoes, its compression method, and its extensions.
fn server_hello_with(
    legacy_version: u16,
    session_id: &[u8],
    compression: u8,
    extensions: &[(u16, Vec<u8>)],
) -> Vec<u8> {
    let mut block = Vec::new();
    for (kind, data) in extensions {
        block.extend_from_slice(&kind.to_be_bytes());
        block.extend_from_slice(&(data.len() as u16).to_be_bytes());
        block.extend_from_slice(data);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&legacy_version.to_be_bytes());
    body.extend_from_slice(&[0x11; 32]);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(compression);
    body.extend_from_slice(&(block.len() as u16).to_be_bytes());
    body.extend_from_slice(&block);

    let mut message = vec![2];
    message.extend_from_slice(&[
        (body.len() >> 16) as u8,
        (body.len() >> 8) as u8,
        body.len() as u8,
    ]);
    message.extend_from_slice(&body);
    message
}

/// A handshake message in a cleartext record, which is how a ServerHello
/// arrives before any key exists.
fn cleartext(message: &[u8]) -> Vec<u8> {
    let mut out = vec![22, 0x03, 0x03];
    out.extend_from_slice(&(message.len() as u16).to_be_bytes());
    out.extend_from_slice(message);
    out
}

/// Moves every byte each side wants to send to the other, until nothing moves.
fn drive(client: &mut Client, server: &mut ServerConnection) {
    for _ in 0..32 {
        let mut moved = false;

        let out = client.take_output();
        if !out.is_empty() {
            moved = true;
            let mut cursor = out.as_slice();
            while server.read_tls(&mut cursor).unwrap() > 0 {}
            server.process_new_packets().unwrap();
        }

        let mut back = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut back).unwrap();
        }
        if !back.is_empty() {
            moved = true;
            client.feed(&back).unwrap();
        }

        if !moved {
            return;
        }
    }
    panic!("the handshake did not settle");
}

#[test]
fn the_first_bytes_are_a_client_hello() {
    let (mut client, _) = pair();
    let out = client.take_output();
    assert_eq!(out[0], 22, "a handshake record");
    assert_eq!(&out[1..3], &[0x03, 0x01], "legacy record version");
    assert_eq!(out[5], 1, "ClientHello");
    let record_len = u16::from_be_bytes([out[3], out[4]]) as usize;
    assert_eq!(record_len, out.len() - 5, "the record covers the message");
    let hello_len = ((out[6] as usize) << 16) | ((out[7] as usize) << 8) | out[8] as usize;
    assert_eq!(
        hello_len,
        record_len - 4,
        "the ClientHello length covers its body"
    );
}

#[test]
fn a_handshake_completes_against_a_real_server() {
    let (mut client, mut server) = pair();
    drive(&mut client, &mut server);
    assert_eq!(client.state(), State::Established, "{:?}", client.error());
}

#[test]
fn the_protocol_the_server_selected_is_the_one_we_asked_for() {
    let (mut client, mut server) = pair();
    drive(&mut client, &mut server);
    assert_eq!(client.state(), State::Established, "{:?}", client.error());
    assert_eq!(client.alpn(), Some(b"http/1.1".as_slice()));
}

/// RFC 7301 §3.2 makes the selected protocol definitive, so a server that
/// negotiates nothing has left the connection with no protocol at all. This
/// client offered one and needs an answer to it.
#[test]
fn a_server_that_negotiates_no_protocol_is_refused() {
    let (mut server, anchor) = certified_offering(&[]);
    let mut client = client_trusting(&anchor);
    let out = client.take_output();
    let mut cursor = out.as_slice();
    while server.read_tls(&mut cursor).unwrap() > 0 {}
    server.process_new_packets().unwrap();
    let mut back = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut back).unwrap();
    }

    assert!(client.feed(&back).is_err());
    assert_eq!(client.alpn(), None);
    assert_eq!(
        client.error().map(|e| (e.alert, e.message)),
        Some((120, "the server did not negotiate ALPN"))
    );
    assert_eq!(client.state(), State::Failed);
}

/// The hole the audit found: the server's answer was never looked at, so a
/// server could pick `h2` and the client went on to write HTTP/1.1 into a
/// stream the peer would parse as HTTP/2.
#[test]
fn a_server_that_selects_h2_is_refused() {
    let (mut server, anchor) = certified_offering(&["h2", "http/1.1"]);
    let mut config = Config::new(
        "localhost",
        Arc::new(Os),
        Arc::new(Roots::from_certs([anchor]).unwrap()),
    );
    config.alpn = vec!["http/1.1".to_string(), "h2".to_string()];
    let mut client = Client::new(config);

    let out = client.take_output();
    let mut cursor = out.as_slice();
    while server.read_tls(&mut cursor).unwrap() > 0 {}
    server.process_new_packets().unwrap();
    let mut back = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut back).unwrap();
    }

    assert!(client.feed(&back).is_err());
    assert_eq!(
        client.error().map(|e| (e.alert, e.message)),
        Some((120, "the server selected an ALPN protocol we do not speak"))
    );
    assert_eq!(client.state(), State::Failed);
}

/// RFC 8446 §4.2.3 pairs P-384 with SHA-384 for CertificateVerify, and this
/// crate has had the P-384 verifier all along for chain signatures. A leaf
/// whose own key is P-384 used to be refused as "a scheme we did not offer".
#[test]
fn a_leaf_with_a_p384_key_completes_a_handshake() {
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384};

    provider();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let der = cert.der().to_vec();
    let private = PrivateKeyDer::Pkcs8(key.serialize_der().into());
    #[allow(deprecated)]
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(der.clone())], private)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let mut client = client_trusting(&der);
    let mut server = ServerConnection::new(Arc::new(config)).unwrap();
    drive(&mut client, &mut server);
    assert_eq!(client.state(), State::Established, "{:?}", client.error());
}

#[test]
fn application_data_travels_both_ways() {
    let (mut client, mut server) = pair();
    drive(&mut client, &mut server);

    client
        .write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let out = client.take_output();
    let mut cursor = out.as_slice();
    while server.read_tls(&mut cursor).unwrap() > 0 {}
    server.process_new_packets().unwrap();
    let mut request = [0u8; 64];
    let n = std::io::Read::read(&mut server.reader(), &mut request).unwrap();
    assert_eq!(&request[..n], b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");

    server
        .writer()
        .write_all(b"HTTP/1.1 200 OK\r\n\r\nhello")
        .unwrap();
    let mut back = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut back).unwrap();
    }
    client.feed(&back).unwrap();
    assert_eq!(client.take_app(), b"HTTP/1.1 200 OK\r\n\r\nhello");
}

#[test]
fn a_close_notify_ends_the_connection_without_an_error() {
    let (mut client, mut server) = pair();
    drive(&mut client, &mut server);

    // A server that is finished says so with a warning-level close_notify.
    // Its level byte is 1 and its description is 0, and reading the level as
    // the description turned every polite close into a failure.
    server.send_close_notify();
    let mut back = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut back).unwrap();
    }
    client.feed(&back).unwrap();
    assert_eq!(client.state(), State::Closed);
    assert_eq!(client.error(), None);
}

#[test]
fn a_byte_at_a_time_still_completes() {
    let (mut client, mut server) = pair();

    // Every record arrives in fragments, which is what a real WTP stream does.
    for _ in 0..64 {
        let out = client.take_output();
        if !out.is_empty() {
            for byte in out {
                let one = [byte];
                let mut cursor = one.as_slice();
                server.read_tls(&mut cursor).unwrap();
                server.process_new_packets().unwrap();
            }
        }
        let mut back = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut back).unwrap();
        }
        if !back.is_empty() {
            for byte in back {
                let one = [byte];
                client.feed(&one).unwrap();
            }
        }
        if client.state() == State::Established {
            break;
        }
    }
    assert_eq!(client.state(), State::Established, "{:?}", client.error());
}

#[test]
fn garbage_before_the_handshake_is_an_error_not_a_panic() {
    let (mut client, _) = pair();
    let result = client.feed(&[0x16, 0x03, 0x03, 0x00, 0x04, 0xff, 0xff, 0xff, 0xff]);
    assert!(result.is_err() || client.state() != State::Established);
}

#[test]
fn a_truncated_record_waits_for_the_rest() {
    let (mut client, _) = pair();
    // A record header claiming ten bytes, with none of them present.
    client.feed(&[0x16, 0x03, 0x03, 0x00, 0x0a]).unwrap();
    assert_eq!(client.state(), State::Handshaking);
}

#[test]
fn a_client_that_does_not_trust_the_server_stops_at_the_certificate() {
    let (mut server, _) = certified();
    let mut client = client_trusting(&unrelated_root());
    let out = client.take_output();
    let mut cursor = out.as_slice();
    while server.read_tls(&mut cursor).unwrap() > 0 {}
    server.process_new_packets().unwrap();
    let mut back = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut back).unwrap();
    }
    let fed = client.feed(&back);
    assert!(fed.is_err(), "an untrusted chain must not be accepted");
    assert_ne!(client.state(), State::Established);
    assert_eq!(
        client.error().map(|e| e.message),
        Some("no trusted root for this chain")
    );
}

#[test]
fn a_key_share_that_forces_a_zero_secret_is_refused() {
    let (mut client, _) = zeroed();
    client.take_output();

    // The all-zero point is one of the eight low-order points: X25519 with it
    // gives back the all-zero shared secret, so every key derived from it is a
    // constant an observer of the handshake already knows.
    let fed = client.feed(&cleartext(&server_hello(0x0304, &[0u8; 32])));
    assert!(fed.is_err(), "a shared secret of zero is not a secret");
    assert_eq!(client.state(), State::Failed);
    assert_eq!(
        client.error().map(|e| (e.alert, e.message)),
        Some((47, "the server's key share is a low-order point"))
    );
    assert_eq!(
        client.take_output(),
        [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2f],
        "illegal_parameter, in the clear, because no key exists yet"
    );
}

#[test]
fn a_refused_server_hello_is_an_alert_the_peer_can_read() {
    let (mut client, _) = zeroed();
    client.take_output();

    // TLS 1.2 selected: this client offers one version, so the peer is told
    // protocol_version rather than watching a stream end.
    let fed = client.feed(&cleartext(&server_hello(0x0303, &[7u8; 32])));
    assert!(fed.is_err());
    assert_eq!(client.error().map(|e| e.alert), Some(70));
    assert_eq!(
        client.take_output(),
        [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46],
        "a fatal alert record with protocol_version in it"
    );
}

/// RFC 8446 §4.1.3: "A client which receives a legacy_session_id_echo field
/// that does not match what it sent in the ClientHello MUST abort the
/// handshake with an 'illegal_parameter' alert."
#[test]
fn a_server_hello_that_does_not_echo_our_session_id_is_refused() {
    let (mut client, _) = zeroed();
    client.take_output();

    let hello = server_hello_with(
        0x0303,
        &[0x22; 32],
        0,
        &[(43, vec![0x03, 0x04]), (51, key_share_message(&[7u8; 32]))],
    );
    assert!(client.feed(&cleartext(&hello)).is_err());
    assert_eq!(
        client.error().map(|e| (e.alert, e.message)),
        Some((47, "server did not echo our session id"))
    );
    assert_eq!(client.state(), State::Failed);
}

/// RFC 8446 §4.2: "There MUST NOT be more than one extension of the same type
/// in a given extension block." A parser that keeps the last value it saw
/// reads two different key shares as one.
#[test]
fn a_server_hello_with_two_key_shares_is_refused() {
    let (mut client, _) = zeroed();
    client.take_output();

    let hello = server_hello_with(
        0x0303,
        &SESSION_ID,
        0,
        &[
            (43, vec![0x03, 0x04]),
            (51, key_share_message(&[7u8; 32])),
            (51, key_share_message(&[9u8; 32])),
        ],
    );
    assert!(client.feed(&cleartext(&hello)).is_err());
    assert_eq!(
        client.error().map(|e| (e.alert, e.message)),
        Some((47, "the server sent the same extension twice"))
    );
}

/// RFC 8446 §4.1.3: `legacy_compression_method` is "a single byte which MUST
/// have the value 0". Nothing is compressed in TLS 1.3, so a hello that names
/// a method is a hello from something that is not a TLS 1.3 server.
#[test]
fn a_server_hello_with_a_compression_method_is_refused() {
    let (mut client, _) = zeroed();
    client.take_output();

    let hello = server_hello_with(
        0x0303,
        &SESSION_ID,
        1,
        &[(43, vec![0x03, 0x04]), (51, key_share_message(&[7u8; 32]))],
    );
    assert!(client.feed(&cleartext(&hello)).is_err());
    assert_eq!(
        client.error().map(|e| (e.alert, e.message)),
        Some((47, "server selected a compression method"))
    );
}

/// RFC 8446 §4.1.3: `legacy_version` "MUST be set to 0x0303", which is what
/// tells a middlebox this is TLS 1.2 while `supported_versions` carries the
/// real answer.
#[test]
fn a_server_hello_that_is_not_tls_1_2_underneath_is_refused() {
    let (mut client, _) = zeroed();
    client.take_output();

    let hello = server_hello_with(
        0x0301,
        &SESSION_ID,
        0,
        &[(43, vec![0x03, 0x04]), (51, key_share_message(&[7u8; 32]))],
    );
    assert!(client.feed(&cleartext(&hello)).is_err());
    assert_eq!(
        client.error().map(|e| (e.alert, e.message)),
        Some((70, "server did not send 0x0303 as legacy_version"))
    );
}

/// RFC 8446 §4.2: "Implementations MUST NOT send extension responses if the
/// remote endpoint did not send the corresponding extension requests... Upon
/// receiving such an extension, an endpoint MUST abort the handshake with an
/// 'unsupported_extension' alert." This client offers no PSK, so a
/// pre_shared_key in the ServerHello is a selection of a mode it never had.
#[test]
fn a_server_hello_with_an_extension_we_did_not_offer_is_refused() {
    let (mut client, _) = zeroed();
    client.take_output();

    let hello = server_hello_with(
        0x0303,
        &SESSION_ID,
        0,
        &[
            (43, vec![0x03, 0x04]),
            (51, key_share_message(&[7u8; 32])),
            (41, vec![0x00, 0x02, 0x00, 0x00]),
        ],
    );
    assert!(client.feed(&cleartext(&hello)).is_err());
    assert_eq!(
        client.error().map(|e| (e.alert, e.message)),
        Some((110, "the server sent an extension we did not offer"))
    );
}

#[test]
fn a_record_that_does_not_authenticate_is_an_alert_the_server_can_read() {
    let (mut client, mut server) = pair();
    drive(&mut client, &mut server);

    server
        .writer()
        .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
        .unwrap();
    let mut back = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut back).unwrap();
    }
    let last = back.len() - 1;
    back[last] ^= 0x01;

    assert!(client.feed(&back).is_err());
    assert_eq!(client.error().map(|e| e.alert), Some(20), "bad_record_mac");
    assert_eq!(client.state(), State::Failed);

    let alert = client.take_output();
    assert_eq!(alert[0], 23, "an alert after the handshake is protected");

    // The oracle reads what we sent: rustls names the alert this client
    // refused the record with.
    let mut cursor = alert.as_slice();
    while server.read_tls(&mut cursor).unwrap() > 0 {}
    let error = server.process_new_packets().unwrap_err();
    assert!(
        matches!(
            error,
            rustls::Error::AlertReceived(rustls::AlertDescription::BadRecordMac)
        ),
        "{error:?}"
    );
}

#[test]
fn a_chain_the_client_refuses_is_an_alert_the_server_can_read() {
    let (mut server, _) = certified();
    let mut client = client_trusting(&unrelated_root());
    let out = client.take_output();
    let mut cursor = out.as_slice();
    while server.read_tls(&mut cursor).unwrap() > 0 {}
    server.process_new_packets().unwrap();
    let mut back = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut back).unwrap();
    }

    assert!(client.feed(&back).is_err());
    assert_eq!(client.error().map(|e| e.alert), Some(42), "bad_certificate");

    let alert = client.take_output();
    assert_eq!(
        alert[0], 23,
        "the handshake keys are installed, so the alert is protected"
    );
    let mut cursor = alert.as_slice();
    while server.read_tls(&mut cursor).unwrap() > 0 {}
    let error = server.process_new_packets().unwrap_err();
    assert!(
        matches!(
            error,
            rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate)
        ),
        "{error:?}"
    );
}

#[test]
fn an_alert_from_the_server_is_not_answered() {
    let (mut client, _) = pair();
    client.take_output();

    // The peer has already said what went wrong; a second alert would be a
    // reply to a connection that is over.
    let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    assert!(client.feed(&alert).is_err());
    assert_eq!(client.state(), State::Failed);
    assert!(
        client.take_output().is_empty(),
        "nothing goes back to a peer that has already aborted"
    );
}
