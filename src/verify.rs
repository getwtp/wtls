//! Certificates and signatures: what makes the handshake mean anything.
//!
//! Two separate jobs, kept separate. `check_chain` decides whether to trust the
//! server's certificate chain, and is behind the [`Verifier`] trait so a test
//! can pin a root. `verify_signature` checks the CertificateVerify signature,
//! which is real cryptography whatever you think of the chain: it proves the
//! peer holds the key in the certificate it sent.

use p256::ecdsa::VerifyingKey as P256Key;
use p384::ecdsa::VerifyingKey as P384Key;
use rsa::pkcs8::DecodePublicKey;
use rsa::pss::VerifyingKey as PssKey;
use rsa::signature::Verifier as _;
use rsa::RsaPublicKey;
use sha2::digest::const_oid::AssociatedOid;
use sha2::digest::FixedOutputReset;
use x509_parser::prelude::*;

use crate::Error;

/// The scheme identifiers this crate verifies, matching what the ClientHello
/// advertises. Anything else is refused rather than guessed at.
pub const RSA_PSS_SHA256: u16 = 0x0804;
pub const ECDSA_P256_SHA256: u16 = 0x0403;
pub const ECDSA_P384_SHA384: u16 = 0x0503;
pub const ED25519: u16 = 0x0807;

/// The signature algorithms this crate verifies, as the DER contents of their
/// OID: the bytes a certificate or an OCSP response actually carries, so no
/// string conversion sits in the comparison.
pub(crate) const OID_RSA_PKCS1_SHA256: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
pub(crate) const OID_RSA_PKCS1_SHA384: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
pub(crate) const OID_RSA_PKCS1_SHA512: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
pub(crate) const OID_RSA_PSS_SHA256: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
pub(crate) const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
pub(crate) const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
pub(crate) const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
/// The SHA-1 hash OID, which is what an OCSP CertID names its issuer with.
pub(crate) const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];

/// Whether a server's chain is acceptable. Kept as a trait because the test
/// needs to pin its own root, and because a real verifier is a policy decision.
pub trait Verifier: Send + Sync {
    /// `staple` is the OCSP response the server sent with its certificate, if
    /// it sent one. A verifier that cannot act on it still has to decide.
    fn verify(
        &self,
        host: &str,
        now_millis: u64,
        chain: &[Vec<u8>],
        staple: Option<&[u8]>,
    ) -> Result<(), Error>;
}

/// Checks one signature over `message` with the key in `spki`, and refuses an
/// algorithm it does not name rather than guessing at it. A certificate's own
/// signature and an OCSP response's are the same problem, so they share this.
pub(crate) fn verify_signed(
    spki: &[u8],
    algorithm: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    match algorithm {
        OID_RSA_PKCS1_SHA256 => rsa_pkcs1::<sha2::Sha256>(spki, message, signature),
        OID_RSA_PKCS1_SHA384 => rsa_pkcs1::<sha2::Sha384>(spki, message, signature),
        OID_RSA_PKCS1_SHA512 => rsa_pkcs1::<sha2::Sha512>(spki, message, signature),
        OID_RSA_PSS_SHA256 => rsa_pss::<sha2::Sha256>(spki, message, signature),
        OID_ECDSA_SHA256 => {
            let key = P256Key::from_public_key_der(spki)
                .map_err(|_| Error::new(42, "the key is not P-256"))?;
            let sig = p256::ecdsa::Signature::from_der(signature)
                .map_err(|_| Error::new(42, "malformed ECDSA signature"))?;
            key.verify(message, &sig)
                .map_err(|_| Error::new(42, "the signature did not verify"))
        }
        OID_ECDSA_SHA384 => {
            let key = P384Key::from_public_key_der(spki)
                .map_err(|_| Error::new(42, "the key is not P-384"))?;
            let sig = p384::ecdsa::Signature::from_der(signature)
                .map_err(|_| Error::new(42, "malformed ECDSA signature"))?;
            key.verify(message, &sig)
                .map_err(|_| Error::new(42, "the signature did not verify"))
        }
        OID_ED25519 => {
            let key = ed25519_dalek::VerifyingKey::from_public_key_der(spki)
                .map_err(|_| Error::new(42, "the key is not Ed25519"))?;
            let sig = ed25519_dalek::Signature::from_slice(signature)
                .map_err(|_| Error::new(42, "malformed Ed25519 signature"))?;
            ed25519_dalek::Verifier::verify(&key, message, &sig)
                .map_err(|_| Error::new(42, "the signature did not verify"))
        }
        _ => Err(Error::new(42, "signed with an algorithm we do not verify")),
    }
}

fn rsa_key(spki: &[u8]) -> Result<RsaPublicKey, Error> {
    RsaPublicKey::from_public_key_der(spki).map_err(|_| Error::new(42, "the key is not RSA"))
}

fn rsa_pkcs1<D>(spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error>
where
    D: sha2::Digest + AssociatedOid,
{
    let key = rsa::pkcs1v15::VerifyingKey::<D>::new(rsa_key(spki)?);
    let sig = rsa::pkcs1v15::Signature::try_from(signature)
        .map_err(|_| Error::new(42, "malformed RSA signature"))?;
    key.verify(message, &sig)
        .map_err(|_| Error::new(42, "the signature did not verify"))
}

fn rsa_pss<D>(spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error>
where
    D: sha2::Digest + FixedOutputReset,
{
    let key = PssKey::<D>::new(rsa_key(spki)?);
    let sig = rsa::pss::Signature::try_from(signature)
        .map_err(|_| Error::new(42, "malformed RSA-PSS signature"))?;
    key.verify(message, &sig)
        .map_err(|_| Error::new(42, "the signature did not verify"))
}

/// Checks a certificate's signature with a key, whether the key came from the
/// next certificate in the path, from the trust store, or from the issuer that
/// delegated OCSP signing to it.
pub(crate) fn verify_certificate(spki: &[u8], cert: &X509Certificate) -> Result<(), Error> {
    verify_signed(
        spki,
        cert.signature_algorithm.oid().as_bytes(),
        cert.tbs_certificate.as_ref(),
        cert.signature_value.data.as_ref(),
    )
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
        // RFC 8446 §4.2.3 pairs the curve with the hash: a P-384 CertificateVerify
        // is SHA-384, which is what the p384 crate's own verifier hashes with.
        ECDSA_P384_SHA384 => {
            let key = P384Key::from_public_key_der(spki.as_slice())
                .map_err(|_| Error::new(42, "leaf key is not a P-384 key"))?;
            let sig = p384::ecdsa::Signature::from_der(signature)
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
