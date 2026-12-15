//! The handshake, proven against a real TLS server before a browser sees it.
//!
//! `rustls` is a dev-dependency here and nowhere else: it is the oracle, not the
//! implementation. A hand-written client that only talks to itself proves
//! nothing about whether it can talk to the world.

use std::io::Write;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection};

use wtls::verify::AcceptAny;
use wtls::{Client, Config, Source, State};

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

fn server() -> ServerConnection {
    provider();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    #[allow(deprecated)]
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key)
        .unwrap();
    ServerConnection::new(Arc::new(config)).unwrap()
}

fn client() -> Client {
    Client::new(Config::new("localhost", Arc::new(Os), Arc::new(AcceptAny)))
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
    let out = client().take_output();
    assert_eq!(out[0], 22, "a handshake record");
    assert_eq!(&out[1..3], &[0x03, 0x01], "legacy record version");
    let record_len = u16::from_be_bytes([out[3], out[4]]) as usize;
    assert_eq!(record_len, out.len() - 5, "the record covers the message");
    let hello_len = ((out[6] as usize) << 16) | ((out[7] as usize) << 8) | out[8] as usize;
    assert_eq!(
        hello_len,
        record_len - 4,
        "the ClientHello length covers its body"
    );
    assert_eq!(out[5], 1, "ClientHello");
}

#[test]
fn a_handshake_completes_against_a_real_server() {
    let mut client = client();
    let mut server = server();
    drive(&mut client, &mut server);
    assert_eq!(client.state(), State::Established, "{:?}", client.error());
}

#[test]
fn application_data_travels_both_ways() {
    let mut client = client();
    let mut server = server();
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
fn a_byte_at_a_time_still_completes() {
    let mut client = client();
    let mut server = server();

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
    let mut client = client();
    let result = client.feed(&[0x16, 0x03, 0x03, 0x00, 0x04, 0xff, 0xff, 0xff, 0xff]);
    assert!(result.is_err() || client.state() != State::Established);
}

#[test]
fn a_truncated_record_waits_for_the_rest() {
    let mut client = client();
    // A record header claiming ten bytes, with none of them present.
    client.feed(&[0x16, 0x03, 0x03, 0x00, 0x0a]).unwrap();
    assert_eq!(client.state(), State::Handshaking);
}
