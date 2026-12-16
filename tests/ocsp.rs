//! Stapled OCSP, against responses this test encodes itself.
//!
//! Nothing in the tree can produce an OCSP response, so the test writes the DER
//! a CA would send, byte for byte. A reader tested against a mock proves only
//! that the mock agrees with the reader.

use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::SigningKey;
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use x509_parser::prelude::*;

use wtls::ocsp::{status, Issuer, Status};
use wtls::{Roots, Verifier};

const HOST: &str = "localhost";
/// 2026-12-15T16:00:00Z, which the responses are written around.
const NOW: i64 = 1_797_350_400_000;
const NOW_TEXT: &str = "20261215160000Z";
const LATER_TEXT: &str = "20261222160000Z";
const EARLIER_TEXT: &str = "20261208160000Z";

const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_OCSP_BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

// ---- a certificate authority, its key, and a leaf under it ----

struct Pki {
    ca: Vec<u8>,
    ca_key: SigningKey,
    leaf: Vec<u8>,
    ca_cert: rcgen::Certificate,
    ca_pair: KeyPair,
}

fn key(seed: u8) -> SigningKey {
    // Fixed scalars: the same bytes every run, which is what a test wants, and
    // different from each other, so a key that should not verify does not.
    let raw = [seed; 32];
    SigningKey::from_bytes(p256::FieldBytes::from_slice(&raw)).unwrap()
}

/// The PKCS#8 for a key this test holds, so rcgen signs certificates with the
/// same key the responses are signed with. Written by hand because the crate
/// that could encode it is behind a feature this build does not need.
fn pkcs8(signing: &SigningKey) -> Vec<u8> {
    let scalar = signing.to_bytes();
    let public = signing.verifying_key().to_encoded_point(false);
    let curve = oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
    let inner = seq(&[
        integer(&[1]),
        octet(&scalar),
        tlv(0xa0, &curve),
        tlv(0xa1, &bit_string(public.as_bytes())),
    ]);
    seq(&[
        integer(&[0]),
        seq(&[
            oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            curve.clone(),
        ]),
        octet(&inner),
    ])
}

fn pair(signing: &SigningKey) -> KeyPair {
    KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(pkcs8(signing).as_slice()),
        &PKCS_ECDSA_P256_SHA256,
    )
    .unwrap()
}

fn pki() -> Pki {
    let ca_key = key(7);
    let ca_pair = pair(&ca_key);

    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "a test CA");
    let ca = params.self_signed(&ca_pair).unwrap();

    let leaf_pair = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec![HOST.to_string()]).unwrap();
    let leaf = leaf_params.signed_by(&leaf_pair, &ca, &ca_pair).unwrap();

    Pki {
        ca: ca.der().to_vec(),
        ca_key,
        leaf: leaf.der().to_vec(),
        ca_cert: ca,
        ca_pair,
    }
}

/// How the CA writes the responder certificate. Everything defaults to what the
/// CA would issue, so a test overrides one field to see what that field alone
/// changes.
struct Delegation {
    ocsp_signing: bool,
    /// `Some` to mint the responder as a CA in its own right.
    is_ca: Option<rcgen::BasicConstraints>,
    /// Include a `keyUsage`, with exactly these purposes.
    key_usage: Option<Vec<KeyUsagePurpose>>,
    /// The last day it is valid; by default long past the test's clock.
    not_after: Option<(i32, u8, u8)>,
}

impl Default for Delegation {
    fn default() -> Self {
        Self {
            ocsp_signing: true,
            is_ca: None,
            key_usage: None,
            not_after: None,
        }
    }
}

/// A responder certificate the CA signed.
fn responder_cert(pki: &Pki, signing: &SigningKey, how: &Delegation) -> Vec<u8> {
    let responder_pair = pair(signing);
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "a test responder");
    if how.ocsp_signing {
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning];
    }
    if let Some(constraints) = how.is_ca.clone() {
        params.is_ca = IsCa::Ca(constraints);
    }
    if let Some(usages) = how.key_usage.clone() {
        params.key_usages = usages;
    }
    if let Some((year, month, day)) = how.not_after {
        params.not_after = rcgen::date_time_ymd(year, month, day);
    }
    params
        .signed_by(&responder_pair, &pki.ca_cert, &pki.ca_pair)
        .unwrap()
        .der()
        .to_vec()
}

/// A responder certificate minted by a CA that is not this one, but carries its
/// exact distinguished name: the names are byte-identical and the keys are not.
/// Who issues the name is what a verifier has to decide for itself.
fn impostor_responder_cert(pki: &Pki, signing: &SigningKey) -> Vec<u8> {
    let (_, real) = parse_x509_certificate(&pki.ca).unwrap();
    let impostor_pair = pair(&key(11));
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "a test CA");
    let impostor_ca = params.self_signed(&impostor_pair).unwrap();
    let (_, impostor) = parse_x509_certificate(impostor_ca.der()).unwrap();
    assert_eq!(
        impostor.tbs_certificate.subject.as_raw(),
        real.tbs_certificate.subject.as_raw(),
        "the impostor has to carry the real name for the test to mean anything"
    );

    responder_cert_signed_by(signing, &impostor_ca, &impostor_pair)
}

/// The responder certificate a CA holding `ca` would issue: correct in every
/// respect except for who signed it.
fn responder_cert_signed_by(
    signing: &SigningKey,
    ca: &rcgen::Certificate,
    ca_pair: &KeyPair,
) -> Vec<u8> {
    let responder_pair = pair(signing);
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "a test responder");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning];
    params
        .signed_by(&responder_pair, ca, ca_pair)
        .unwrap()
        .der()
        .to_vec()
}

// ---- DER, written by hand ----

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = contents.len();
    if length < 0x80 {
        out.push(length as u8);
    } else if length <= 0xff {
        out.push(0x81);
        out.push(length as u8);
    } else {
        out.push(0x82);
        out.push((length >> 8) as u8);
        out.push(length as u8);
    }
    out.extend_from_slice(contents);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn octet(bytes: &[u8]) -> Vec<u8> {
    tlv(0x04, bytes)
}

fn oid(body: &[u8]) -> Vec<u8> {
    tlv(0x06, body)
}

fn integer(bytes: &[u8]) -> Vec<u8> {
    tlv(0x02, bytes)
}

fn time(text: &str) -> Vec<u8> {
    tlv(0x18, text.as_bytes())
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut contents = vec![0u8];
    contents.extend_from_slice(bytes);
    tlv(0x03, &contents)
}

/// What a responder answered about the leaf.
#[derive(Clone, Copy, PartialEq)]
enum Answer {
    Good,
    Revoked,
    Unknown,
}

struct Response {
    answer: Answer,
    this_update: &'static str,
    next_update: Option<&'static str>,
    /// Sign with this key instead of the CA's, and staple its certificate.
    delegated: Option<(Vec<u8>, SigningKey)>,
    /// Break the signature on the way out.
    tamper: bool,
    /// Answer about this serial instead of the leaf's.
    serial: Option<Vec<u8>>,
}

impl Default for Response {
    fn default() -> Self {
        Self {
            answer: Answer::Good,
            this_update: NOW_TEXT,
            next_update: Some(LATER_TEXT),
            delegated: None,
            tamper: false,
            serial: None,
        }
    }
}

fn sign(signing: &SigningKey, message: &[u8]) -> Vec<u8> {
    let digest = Sha256::digest(message);
    let signature: p256::ecdsa::Signature = signing.sign_prehash(&digest).unwrap();
    signature.to_der().as_bytes().to_vec()
}

fn encode(pki: &Pki, options: &Response) -> Vec<u8> {
    let (_, ca) = parse_x509_certificate(&pki.ca).unwrap();
    let (_, leaf) = parse_x509_certificate(&pki.leaf).unwrap();

    let name_hash = Sha1::digest(ca.tbs_certificate.subject.as_raw());
    let key_hash = Sha1::digest(
        ca.tbs_certificate
            .subject_pki
            .subject_public_key
            .data
            .as_ref(),
    );
    let serial = options
        .serial
        .clone()
        .unwrap_or_else(|| leaf.tbs_certificate.raw_serial().to_vec());

    let cert_id = seq(&[
        seq(&[oid(OID_SHA1), tlv(0x05, &[])]),
        octet(&name_hash),
        octet(&key_hash),
        integer(&serial),
    ]);

    let cert_status = match options.answer {
        Answer::Good => tlv(0x80, &[]),
        Answer::Revoked => tlv(0xa1, &[]),
        Answer::Unknown => tlv(0x82, &[]),
    };

    let mut single = vec![cert_id, cert_status, time(options.this_update)];
    if let Some(next) = options.next_update {
        single.push(tlv(0xa0, &time(next)));
    }
    let single = seq(&single);

    let data = seq(&[
        tlv(0xa1, ca.tbs_certificate.subject.as_raw()),
        time(NOW_TEXT),
        seq(&[single]),
    ]);

    let (signing, certs) = match &options.delegated {
        Some((der, key)) => (key, vec![der.clone()]),
        None => (&pki.ca_key, Vec::new()),
    };
    let mut signature = sign(signing, &data);
    if options.tamper {
        let last = signature.len() - 1;
        signature[last] ^= 0x01;
    }

    let mut basic = vec![data, seq(&[oid(OID_ECDSA_SHA256)]), bit_string(&signature)];
    if !certs.is_empty() {
        basic.push(tlv(0xa0, &seq(&certs)));
    }
    let basic = seq(&basic);

    let response_bytes = seq(&[oid(OID_OCSP_BASIC), octet(&basic)]);
    seq(&[tlv(0x0a, &[0]), tlv(0xa0, &response_bytes)])
}

fn check(pki: &Pki, options: &Response) -> Status {
    let (_, ca) = parse_x509_certificate(&pki.ca).unwrap();
    let (_, leaf) = parse_x509_certificate(&pki.leaf).unwrap();
    let issuer = Issuer::certificate(&ca);
    status(&encode(pki, options), &leaf, &issuer, NOW as u64)
}

// ---- the cases ----

#[test]
fn a_good_answer_is_good() {
    assert!(matches!(check(&pki(), &Response::default()), Status::Good));
}

#[test]
fn a_revoked_answer_is_revoked() {
    let options = Response {
        answer: Answer::Revoked,
        ..Response::default()
    };
    assert!(matches!(check(&pki(), &options), Status::Revoked));
}

#[test]
fn an_answer_about_another_serial_settles_nothing() {
    let options = Response {
        serial: Some(vec![0x2a]),
        ..Response::default()
    };
    assert!(matches!(check(&pki(), &options), Status::Unusable(_)));
}

#[test]
fn an_expired_answer_settles_nothing() {
    let options = Response {
        this_update: EARLIER_TEXT,
        next_update: Some(EARLIER_TEXT),
        ..Response::default()
    };
    assert!(matches!(check(&pki(), &options), Status::Unusable(_)));
}

#[test]
fn an_unknown_answer_settles_nothing() {
    let options = Response {
        answer: Answer::Unknown,
        ..Response::default()
    };
    assert!(matches!(check(&pki(), &options), Status::Unusable(_)));
}

#[test]
fn an_answer_with_no_next_update_settles_nothing() {
    let options = Response {
        next_update: None,
        ..Response::default()
    };
    assert!(matches!(check(&pki(), &options), Status::Unusable(_)));
}

#[test]
fn a_broken_signature_settles_nothing() {
    let options = Response {
        tamper: true,
        ..Response::default()
    };
    assert!(matches!(check(&pki(), &options), Status::Unusable(_)));
}

#[test]
fn a_delegated_responder_allowed_to_sign_ocsp_is_believed() {
    let pki = pki();
    let signing = key(9);
    let cert = responder_cert(&pki, &signing, &Delegation::default());
    let options = Response {
        answer: Answer::Revoked,
        delegated: Some((cert, signing)),
        ..Response::default()
    };
    assert!(matches!(check(&pki, &options), Status::Revoked));
}

#[test]
fn a_delegated_responder_can_say_good_as_well_as_revoked() {
    let pki = pki();
    let signing = key(9);
    let cert = responder_cert(&pki, &signing, &Delegation::default());
    let options = Response {
        answer: Answer::Good,
        delegated: Some((cert, signing)),
        ..Response::default()
    };
    assert!(matches!(check(&pki, &options), Status::Good));
}

/// The attack getwtp/wtls#1 names: a CA's distinguished name is public, so a
/// responder carrying it and signed by a key that CA never held must not be
/// mistaken for one the CA delegated to.
#[test]
fn a_responder_carrying_the_issuers_name_but_another_key_is_not_believed() {
    let pki = pki();
    let signing = key(9);
    let cert = impostor_responder_cert(&pki, &signing);
    let options = Response {
        answer: Answer::Good,
        delegated: Some((cert, signing)),
        ..Response::default()
    };
    assert!(matches!(check(&pki, &options), Status::Unusable(_)));
}

/// The same hole, in the direction that observable through the whole chain: a
/// forged responder could staple "revoked" about any certificate, so a name
/// alone decided whether a connection lived or died.
#[test]
fn a_forged_responder_cannot_revoke_a_certificate_of_the_real_issuer() {
    let pki = pki();
    let roots = Roots::from_certs([pki.ca.clone()]).unwrap();
    let chain = vec![pki.leaf.clone(), pki.ca.clone()];

    let signing = key(9);
    let forged = encode(
        &pki,
        &Response {
            answer: Answer::Revoked,
            delegated: Some((impostor_responder_cert(&pki, &signing), signing)),
            ..Response::default()
        },
    );
    roots
        .verify(HOST, NOW as u64, &chain, Some(&forged))
        .unwrap();

    // The real CA's own answer is still acted on.
    let truth = encode(
        &pki,
        &Response {
            answer: Answer::Revoked,
            ..Response::default()
        },
    );
    assert!(roots
        .verify(HOST, NOW as u64, &chain, Some(&truth))
        .is_err());
}

#[test]
fn a_delegated_responder_without_the_usage_is_not() {
    let pki = pki();
    let signing = key(10);
    let cert = responder_cert(
        &pki,
        &signing,
        &Delegation {
            ocsp_signing: false,
            ..Delegation::default()
        },
    );
    let options = Response {
        answer: Answer::Revoked,
        delegated: Some((cert, signing)),
        ..Response::default()
    };
    assert!(matches!(check(&pki, &options), Status::Unusable(_)));
}

#[test]
fn a_delegated_responder_that_is_itself_a_ca_is_not_believed() {
    let pki = pki();
    let signing = key(10);
    let cert = responder_cert(
        &pki,
        &signing,
        &Delegation {
            is_ca: Some(rcgen::BasicConstraints::Unconstrained),
            ..Delegation::default()
        },
    );
    let options = Response {
        answer: Answer::Revoked,
        delegated: Some((cert, signing)),
        ..Response::default()
    };
    assert!(matches!(check(&pki, &options), Status::Unusable(_)));
}

#[test]
fn a_delegated_responder_not_allowed_to_sign_is_not_believed() {
    let pki = pki();
    let signing = key(10);
    let cert = responder_cert(
        &pki,
        &signing,
        &Delegation {
            key_usage: Some(vec![KeyUsagePurpose::KeyCertSign]),
            ..Delegation::default()
        },
    );
    let options = Response {
        answer: Answer::Revoked,
        delegated: Some((cert, signing)),
        ..Response::default()
    };
    assert!(matches!(check(&pki, &options), Status::Unusable(_)));
}

#[test]
fn an_expired_delegated_responder_is_not_believed() {
    let pki = pki();
    let signing = key(10);
    let cert = responder_cert(
        &pki,
        &signing,
        &Delegation {
            not_after: Some((2026, 12, 1)),
            ..Delegation::default()
        },
    );
    let options = Response {
        answer: Answer::Revoked,
        delegated: Some((cert, signing)),
        ..Response::default()
    };
    assert!(matches!(check(&pki, &options), Status::Unusable(_)));
}

#[test]
fn a_revoked_staple_fails_the_chain() {
    let pki = pki();
    let roots = Roots::from_certs([pki.ca.clone()]).unwrap();
    let chain = vec![pki.leaf.clone(), pki.ca.clone()];

    let revoked = encode(
        &pki,
        &Response {
            answer: Answer::Revoked,
            ..Response::default()
        },
    );
    let error = roots
        .verify(HOST, NOW as u64, &chain, Some(&revoked))
        .unwrap_err();
    assert_eq!(error.message, "the server's certificate is revoked");

    let good = encode(&pki, &Response::default());
    roots.verify(HOST, NOW as u64, &chain, Some(&good)).unwrap();
}

/// A path of one is the shape a chain has when the issuer is the trust anchor
/// itself, and it is what `tests/chain.rs` pins. The staple there answers a
/// question this client asked about this exact certificate, so an answer of
/// "revoked" has to end the handshake rather than be dropped for want of a
/// second certificate to read the CertID against.
#[test]
fn a_revoked_staple_fails_a_single_certificate_chain() {
    let pki = pki();
    let roots = Roots::from_certs([pki.ca.clone()]).unwrap();
    let chain = vec![pki.leaf.clone()];

    let revoked = encode(
        &pki,
        &Response {
            answer: Answer::Revoked,
            ..Response::default()
        },
    );
    let error = roots
        .verify(HOST, NOW as u64, &chain, Some(&revoked))
        .unwrap_err();
    assert_eq!(error.message, "the server's certificate is revoked");

    let good = encode(&pki, &Response::default());
    roots.verify(HOST, NOW as u64, &chain, Some(&good)).unwrap();
}

#[test]
fn a_staple_that_settles_nothing_does_not_fail_the_chain() {
    let pki = pki();
    let roots = Roots::from_certs([pki.ca.clone()]).unwrap();
    let chain = vec![pki.leaf.clone(), pki.ca.clone()];
    let nonsense = vec![0x30, 0x03, 0x02, 0x01, 0x00];
    roots
        .verify(HOST, NOW as u64, &chain, Some(&nonsense))
        .unwrap();
}
