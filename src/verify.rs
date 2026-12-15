//! Certificates and signatures: what makes the handshake mean anything.
//!
//! Two separate jobs, kept separate. `check_chain` decides whether to trust the
//! server's certificate chain, and is behind the [`Verifier`] trait so a test
//! can pin a root. `verify_signature` checks the CertificateVerify signature,
//! which is real cryptography whatever you think of the chain: it proves the
//! peer holds the key in the certificate it sent.

use p256::ecdsa::VerifyingKey as P256Key;
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier as _;
use rsa::RsaPublicKey;
use x509_parser::prelude::*;

use crate::Error;

/// The scheme identifiers this crate verifies, matching what the ClientHello
/// advertises. Anything else is refused rather than guessed at.
pub const RSA_PSS_SHA256: u16 = 0x0804;
pub const ECDSA_P256_SHA256: u16 = 0x0403;
pub const ED25519: u16 = 0x0807;

/// Whether a server's chain is acceptable. Kept as a trait because the test
/// needs to pin its own root, and because a real verifier is a policy decision.
pub trait Verifier: Send + Sync {
    fn verify(&self, host: &str, now_millis: u64, chain: &[Vec<u8>]) -> Result<(), Error>;
}

/// Accepts any chain. **Test only**: it exists so the handshake can be proven
/// against a locally generated certificate before chain validation is written,
/// and it must never be reachable from the browser path.
pub struct AcceptAny;

impl Verifier for AcceptAny {
    fn verify(&self, _host: &str, _now_millis: u64, _chain: &[Vec<u8>]) -> Result<(), Error> {
        Ok(())
    }
}

/// Verifies a CertificateVerify signature with the leaf's public key.
pub fn verify_signature(
    leaf_der: &[u8],
    scheme: u16,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let spki = subject_public_key(leaf_der)?;
    match scheme {
        ECDSA_P256_SHA256 => {
            let key = P256Key::from_public_key_der(spki.as_slice())
                .map_err(|_| Error::new(42, "leaf key is not a P-256 key"))?;
            let sig = p256::ecdsa::Signature::from_der(signature)
                .map_err(|_| Error::new(51, "malformed ECDSA signature"))?;
            key.verify(message, &sig)
                .map_err(|_| Error::new(51, "bad ECDSA CertificateVerify"))
        }
        RSA_PSS_SHA256 => {
            let key = RsaPublicKey::from_public_key_der(spki.as_slice())
                .map_err(|_| Error::new(42, "leaf key is not an RSA key"))?;
            let verifier = rsa::pss::VerifyingKey::<sha2::Sha256>::new(key);
            let sig = rsa::pss::Signature::try_from(signature)
                .map_err(|_| Error::new(51, "malformed RSA-PSS signature"))?;
            verifier
                .verify(message, &sig)
                .map_err(|_| Error::new(51, "bad RSA-PSS CertificateVerify"))
        }
        ED25519 => {
            let key = ed25519_dalek::VerifyingKey::from_public_key_der(spki.as_slice())
                .map_err(|_| Error::new(42, "leaf key is not an Ed25519 key"))?;
            let sig = ed25519_dalek::Signature::from_slice(signature)
                .map_err(|_| Error::new(51, "malformed Ed25519 signature"))?;
            ed25519_dalek::Verifier::verify(&key, message, &sig)
                .map_err(|_| Error::new(51, "bad Ed25519 CertificateVerify"))
        }
        _ => Err(Error::new(
            47,
            "server signed with a scheme we did not offer",
        )),
    }
}

/// The subject public key info, as DER, from a certificate.
pub fn subject_public_key(cert_der: &[u8]) -> Result<Vec<u8>, Error> {
    let (_, cert) = parse_x509_certificate(cert_der)
        .map_err(|_| Error::new(42, "certificate did not parse"))?;
    Ok(cert.tbs_certificate.subject_pki.raw.to_vec())
}

/// The names a certificate is valid for, for the verifier to check against.
pub fn subject_names(cert_der: &[u8]) -> Result<Vec<String>, Error> {
    let (_, cert) = parse_x509_certificate(cert_der)
        .map_err(|_| Error::new(42, "certificate did not parse"))?;
    let mut names = Vec::new();
    let Some(extension) = cert
        .subject_alternative_name()
        .map_err(|_| Error::new(42, "bad SAN"))?
    else {
        return Ok(names);
    };
    for name in &extension.value.general_names {
        if let GeneralName::DNSName(dns) = name {
            names.push(dns.to_string());
        }
    }
    Ok(names)
}

/// Expiry, in milliseconds since the epoch, for the verifier's clock check.
pub fn validity(cert_der: &[u8]) -> Result<(i64, i64), Error> {
    let (_, cert) = parse_x509_certificate(cert_der)
        .map_err(|_| Error::new(42, "certificate did not parse"))?;
    let validity = cert.validity();
    Ok((
        validity.not_before.timestamp() * 1000,
        validity.not_after.timestamp() * 1000,
    ))
}
