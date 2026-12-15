//! Certificate chains: is this leaf, for this name, at this time, issued up to
//! a root we trust?
//!
//! One linear path, the one the server sent. No AIA fetching, no alternate
//! paths, no cross-signing: a chain that needs any of those fails here and will
//! find its own answer later. What is enforced is what a proxy needs to be
//! honest about — the leaf names the host, every certificate in the path is
//! valid now, every issuer is a CA allowed to sign certificates, every
//! signature verifies, and the path ends at an anchor.

use std::net::IpAddr;
use std::str::FromStr;

use sha2::digest::const_oid::AssociatedOid;
use sha2::digest::FixedOutputReset;

use p256::ecdsa::VerifyingKey as P256Key;
use p384::ecdsa::VerifyingKey as P384Key;
use rsa::pkcs1v15::VerifyingKey as Pkcs1Key;
use rsa::pkcs8::DecodePublicKey;
use rsa::pss::VerifyingKey as PssKey;
use rsa::signature::Verifier as _;
use rsa::RsaPublicKey;
use x509_parser::prelude::*;

use crate::roots::Roots;
use crate::verify::Verifier;
use crate::Error;

impl Verifier for Roots {
    fn verify(&self, host: &str, now_millis: u64, chain: &[Vec<u8>]) -> Result<(), Error> {
        if chain.is_empty() {
            return Err(Error::new(42, "server sent no certificate"));
        }
        let mut parsed = Vec::with_capacity(chain.len());
        for der in chain {
            let (_, cert) = parse_x509_certificate(der)
                .map_err(|_| Error::new(42, "certificate did not parse"))?;
            parsed.push(cert);
        }

        for cert in &parsed {
            check_validity(cert, now_millis)?;
        }
        check_host(&parsed[0], host)?;

        for link in parsed.windows(2) {
            let (child, parent) = (&link[0], &link[1]);
            if child.tbs_certificate.issuer.as_raw() != parent.tbs_certificate.subject.as_raw() {
                return Err(Error::new(42, "the chain does not chain"));
            }
            check_issuer(parent)?;
            verify_with_spki(parent.tbs_certificate.subject_pki.raw, child)?;
        }

        let last = parsed.last().expect("checked non-empty");
        if let Some(anchor) = self
            .anchors
            .iter()
            .find(|anchor| anchor.subject == last.tbs_certificate.issuer.as_raw())
        {
            return verify_with_spki(&anchor.spki, last);
        }

        // A server may send the root itself. It is trusted only if the exact
        // subject and key we have in the store are the ones in the path.
        let presented_root = last.tbs_certificate.subject.as_raw();
        let trusted = self.anchors.iter().any(|anchor| {
            anchor.subject == presented_root && anchor.spki == last.tbs_certificate.subject_pki.raw
        });
        if trusted {
            Ok(())
        } else {
            Err(Error::new(42, "no trusted root for this chain"))
        }
    }
}

fn check_validity(cert: &X509Certificate, now_millis: u64) -> Result<(), Error> {
    let validity = cert.validity();
    let not_before = validity.not_before.timestamp() * 1000;
    let not_after = validity.not_after.timestamp() * 1000;
    let now = now_millis as i64;
    if (now as i128) < not_before as i128 {
        return Err(Error::new(42, "certificate is not valid yet"));
    }
    if (now as i128) > not_after as i128 {
        return Err(Error::new(42, "certificate has expired"));
    }
    Ok(())
}

/// The issuer has to be allowed to issue: `basicConstraints` says CA, and a
/// `keyUsage` that is present has to allow certificate signing.
fn check_issuer(cert: &X509Certificate) -> Result<(), Error> {
    let constraints = cert
        .basic_constraints()
        .map_err(|_| Error::new(42, "bad basic constraints"))?
        .ok_or(Error::new(42, "issuer does not say it is a CA"))?;
    if !constraints.value.ca {
        return Err(Error::new(42, "issuer is not a CA"));
    }
    if let Some(usage) = cert
        .key_usage()
        .map_err(|_| Error::new(42, "bad key usage"))?
    {
        if !usage.value.key_cert_sign() {
            return Err(Error::new(42, "issuer may not sign certificates"));
        }
    }
    Ok(())
}

fn check_host(cert: &X509Certificate, host: &str) -> Result<(), Error> {
    let extension = cert
        .subject_alternative_name()
        .map_err(|_| Error::new(42, "bad subject alternative name"))?
        .ok_or(Error::new(42, "certificate names no host"))?;

    let mut dns = Vec::new();
    let mut addresses = Vec::new();
    for name in &extension.value.general_names {
        match name {
            GeneralName::DNSName(value) => dns.push(value.to_string()),
            GeneralName::IPAddress(value) => addresses.push(value.to_vec()),
            _ => {}
        }
    }

    if let Ok(ip) = IpAddr::from_str(host) {
        let wanted: Vec<u8> = match ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        if addresses.contains(&wanted) {
            return Ok(());
        }
        return Err(Error::new(42, "certificate does not name this address"));
    }

    if dns.iter().any(|name| name_matches(name, host)) {
        return Ok(());
    }
    Err(Error::new(42, "certificate does not name this host"))
}

/// RFC 6125 matching, with one relaxed rule that every real CA depends on: a
/// wildcard covers exactly one label, and `*` anywhere else is not a wildcard.
pub fn name_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.contains('*') {
            return false;
        }
        let Some(label) = host.strip_suffix(&format!(".{suffix}")) else {
            return false;
        };
        return !label.is_empty() && !label.contains('.');
    }
    !pattern.contains('*') && pattern == host
}

/// Checks a certificate's signature with a key, whether the key came from the
/// next certificate in the path or from the trust store.
fn verify_with_spki(spki: &[u8], cert: &X509Certificate) -> Result<(), Error> {
    let algorithm = cert.signature_algorithm.oid().to_id_string();
    let message = cert.tbs_certificate.as_ref();
    let signature = cert.signature_value.data.as_ref();

    match algorithm.as_str() {
        "1.2.840.113549.1.1.11" => rsa_pkcs1::<sha2::Sha256>(spki, message, signature),
        "1.2.840.113549.1.1.12" => rsa_pkcs1::<sha2::Sha384>(spki, message, signature),
        "1.2.840.113549.1.1.13" => rsa_pkcs1::<sha2::Sha512>(spki, message, signature),
        "1.2.840.113549.1.1.10" => rsa_pss::<sha2::Sha256>(spki, message, signature),
        "1.2.840.10045.4.3.2" => {
            let key = P256Key::from_public_key_der(spki)
                .map_err(|_| Error::new(42, "issuer key is not P-256"))?;
            let sig = p256::ecdsa::Signature::from_der(signature)
                .map_err(|_| Error::new(42, "malformed ECDSA signature"))?;
            key.verify(message, &sig)
                .map_err(|_| Error::new(42, "certificate signature did not verify"))
        }
        "1.2.840.10045.4.3.3" => {
            let key = P384Key::from_public_key_der(spki)
                .map_err(|_| Error::new(42, "issuer key is not P-384"))?;
            let sig = p384::ecdsa::Signature::from_der(signature)
                .map_err(|_| Error::new(42, "malformed ECDSA signature"))?;
            key.verify(message, &sig)
                .map_err(|_| Error::new(42, "certificate signature did not verify"))
        }
        "1.3.101.112" => {
            let key = ed25519_dalek::VerifyingKey::from_public_key_der(spki)
                .map_err(|_| Error::new(42, "issuer key is not Ed25519"))?;
            let sig = ed25519_dalek::Signature::from_slice(signature)
                .map_err(|_| Error::new(42, "malformed Ed25519 signature"))?;
            ed25519_dalek::Verifier::verify(&key, message, &sig)
                .map_err(|_| Error::new(42, "certificate signature did not verify"))
        }
        _ => Err(Error::new(
            42,
            "certificate signed with an algorithm we do not verify",
        )),
    }
}

fn rsa_key(spki: &[u8]) -> Result<RsaPublicKey, Error> {
    RsaPublicKey::from_public_key_der(spki).map_err(|_| Error::new(42, "issuer key is not RSA"))
}

fn rsa_pkcs1<D>(spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error>
where
    D: sha2::Digest + AssociatedOid,
{
    let key = Pkcs1Key::<D>::new(rsa_key(spki)?);
    let sig = rsa::pkcs1v15::Signature::try_from(signature)
        .map_err(|_| Error::new(42, "malformed RSA signature"))?;
    key.verify(message, &sig)
        .map_err(|_| Error::new(42, "certificate signature did not verify"))
}

fn rsa_pss<D>(spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error>
where
    D: sha2::Digest + FixedOutputReset,
{
    let key = PssKey::<D>::new(rsa_key(spki)?);
    let sig = rsa::pss::Signature::try_from(signature)
        .map_err(|_| Error::new(42, "malformed RSA-PSS signature"))?;
    key.verify(message, &sig)
        .map_err(|_| Error::new(42, "certificate signature did not verify"))
}
