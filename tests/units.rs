//! The pieces underneath the handshake, tested where they can fail alone.
//!
//! The signature path lives in the interop tests, because a signature is worth
//! testing against another implementation rather than against itself.

use wtls::record::{Records, ALERT, APPLICATION, HANDSHAKE};
use wtls::suite::Suite;
use wtls::verify::{subject_names, validity};
use wtls::{keys, Error};

fn traffic(secret: u8) -> keys::TrafficKeys {
    keys::derive_keys(&[secret; 32], Suite::Aes128GcmSha256)
}

#[test]
fn a_record_round_trips_through_the_cipher() {
    let mut write = Records::new();
    write.install_write(traffic(7));
    let mut out = Vec::new();
    write.seal(APPLICATION, b"hello", &mut out).unwrap();
    assert_eq!(out[0], APPLICATION, "the outer type hides the inner one");
    assert_ne!(&out[5..], b"hello", "the body is not plaintext on the wire");

    let mut read = Records::new();
    read.install_handshake_read(traffic(7));
    let (kind, plain, used) = read.open(&out).unwrap().unwrap();
    assert_eq!(kind, APPLICATION);
    assert_eq!(plain, b"hello");
    assert_eq!(used, out.len());
}

#[test]
fn a_tampered_record_fails_authentication() {
    let mut write = Records::new();
    write.install_write(traffic(7));
    let mut out = Vec::new();
    write.seal(ALERT, b"hi", &mut out).unwrap();
    let last = out.len() - 1;
    out[last] ^= 0x01;

    let mut read = Records::new();
    read.install_handshake_read(traffic(7));
    assert!(read.open(&out).is_err());
}

#[test]
fn a_record_under_the_wrong_key_fails_authentication() {
    let mut write = Records::new();
    write.install_write(traffic(7));
    let mut out = Vec::new();
    write.seal(APPLICATION, b"hi", &mut out).unwrap();

    let mut read = Records::new();
    read.install_handshake_read(traffic(8));
    assert!(read.open(&out).is_err());
}

#[test]
fn the_second_record_does_not_verify_as_the_first() {
    let mut write = Records::new();
    write.install_write(traffic(7));
    let mut out = Vec::new();
    write.seal(APPLICATION, b"one", &mut out).unwrap();
    let first = out.clone();
    out.clear();
    write.seal(APPLICATION, b"one", &mut out).unwrap();
    assert_ne!(first, out, "the sequence number is in the nonce");
    assert_eq!(first.len(), out.len());
}

#[test]
fn a_partial_record_waits_for_the_rest() {
    let mut write = Records::new();
    write.install_write(traffic(7));
    let mut out = Vec::new();
    write.seal(APPLICATION, b"hello", &mut out).unwrap();
    assert!(!Records::is_complete(&out[..4]));
    assert!(!Records::is_complete(&out[..out.len() - 1]));
    assert!(Records::is_complete(&out));
}

#[test]
fn a_plaintext_record_after_the_handshake_is_refused() {
    let mut read = Records::new();
    read.install_handshake_read(traffic(7));
    let mut out = Vec::new();
    read.seal_plain(HANDSHAKE, b"cleartext", &mut out);
    let error = read.open(&out).unwrap_err();
    assert_eq!(
        error,
        Error::new(10, "plaintext record after the handshake")
    );
}

#[test]
fn the_nonce_end_carries_the_sequence_number() {
    let keys = traffic(3);
    assert_eq!(keys.nonce(0), keys.iv);
    assert_ne!(keys.nonce(1), keys.iv);
    assert_ne!(keys.nonce(1), keys.nonce(2));
}

/// A key set labelled AES-GCM that carries a ChaCha Poly1305 key: the lengths
/// disagree, which is the failure the record layer has to refuse rather than
/// seal with. Built through the public derivation so nothing here can construct
/// keys the crate itself would not.
fn mismatched() -> keys::TrafficKeys {
    let mut wrong = keys::derive_keys(&[9u8; 32], Suite::Chacha20Poly1305Sha256);
    wrong.suite = Suite::Aes128GcmSha256;
    wrong
}

#[test]
fn a_seal_that_fails_writes_no_record() {
    let mut records = Records::new();
    records.install_write(mismatched());
    let mut out = Vec::new();
    let error = records.seal(APPLICATION, b"hello", &mut out).unwrap_err();
    assert_eq!(
        error,
        Error::new(80, "the traffic key does not match the suite")
    );
    assert!(out.is_empty(), "a record that did not seal is not a record");
}

#[test]
fn a_failed_seal_does_not_consume_a_sequence_number() {
    let mut broken = Records::new();
    broken.install_write(mismatched());
    let mut out = Vec::new();
    assert!(broken.seal(APPLICATION, b"one", &mut out).is_err());
    broken.install_write(traffic(7));
    broken.seal(APPLICATION, b"one", &mut out).unwrap();

    let mut straight = Records::new();
    straight.install_write(traffic(7));
    let mut expected = Vec::new();
    straight.seal(APPLICATION, b"one", &mut expected).unwrap();
    assert_eq!(
        out, expected,
        "the failed record is neither on the wire nor in the sequence"
    );
}

#[test]
fn an_alert_before_the_keys_is_clear_and_after_them_is_not() {
    let mut records = Records::new();
    let mut out = Vec::new();
    records.seal_alert(40, &mut out).unwrap();
    assert_eq!(
        out,
        [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
        "a fatal handshake_failure, in the clear, at the record version 1.3 wants"
    );

    let mut records = Records::new();
    records.install_write(traffic(7));
    let mut sealed = Vec::new();
    records.seal_alert(40, &mut sealed).unwrap();
    assert_eq!(sealed[0], APPLICATION, "an alert with keys is protected");

    let mut read = Records::new();
    read.install_handshake_read(traffic(7));
    let (kind, plain, _) = read.open(&sealed).unwrap().unwrap();
    assert_eq!(kind, ALERT);
    assert_eq!(plain, [2, 40]);
}

#[test]
fn finished_depends_on_the_transcript() {
    let mut schedule = keys::Schedule::new();
    let suite = Suite::Aes128GcmSha256;
    let shared = [5u8; 32];
    let transcript = keys::hash(b"client hello and server hello");
    let _ = schedule.handshake(&shared, &transcript, suite);

    let one = schedule.server_finished(&transcript);
    let other = schedule.server_finished(&keys::hash(b"something else"));
    assert_ne!(one, other);
}

#[test]
fn a_certificate_says_what_it_is_for() {
    let cert = rcgen::generate_simple_self_signed(vec![
        "example.test".to_string(),
        "www.example.test".to_string(),
    ])
    .unwrap();
    let der = cert.cert.der();

    let names = subject_names(der).unwrap();
    assert_eq!(names, vec!["example.test", "www.example.test"]);

    let (not_before, not_after) = validity(der).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    assert!(not_before <= now && now <= not_after);
}
