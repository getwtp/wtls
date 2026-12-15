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

use x509_parser::prelude::*;

use crate::ocsp;
use crate::roots::Roots;
use crate::verify::{verify_signed, Verifier};
use crate::Error;

impl Verifier for Roots {
    fn verify(
        &self,
        host: &str,
        now_millis: u64,
        chain: &[Vec<u8>],
        staple: Option<&[u8]>,
    ) -> Result<(), Error> {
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
        let trusted = if let Some(anchor) = self
            .anchors
            .iter()
            .find(|anchor| anchor.subject == last.tbs_certificate.issuer.as_raw())
        {
            verify_with_spki(&anchor.spki, last)?;
            true
        } else {
            // A server may send the root itself. It is trusted only if the
            // exact subject and key we have in the store are the ones in the
            // path.
            let presented_root = last.tbs_certificate.subject.as_raw();
            self.anchors.iter().any(|anchor| {
                anchor.subject == presented_root
                    && anchor.spki == last.tbs_certificate.subject_pki.raw
            })
        };
        if !trusted {
            return Err(Error::new(42, "no trusted root for this chain"));
        }

        check_revocation(&parsed, staple, now_millis)
    }
}

/// A staple is only acted on when there is one. The issuer is the next
/// certificate in the path, so a path of one has nothing to check it against.
/// A revoked answer fails the handshake; anything else the response cannot
/// settle is ignored, which is what a browser does with a staple it cannot use.
fn check_revocation(
    chain: &[X509Certificate],
    staple: Option<&[u8]>,
    now_millis: u64,
) -> Result<(), Error> {
    let Some(staple) = staple else {
        return Ok(());
    };
    let (Some(leaf), Some(issuer)) = (chain.first(), chain.get(1)) else {
        return Ok(());
    };
    match ocsp::status(staple, leaf, issuer, now_millis) {
        ocsp::Status::Revoked => Err(Error::new(42, "the server's certificate is revoked")),
        _ => Ok(()),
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
    verify_signed(
        spki,
        cert.signature_algorithm.oid().as_bytes(),
        cert.tbs_certificate.as_ref(),
        cert.signature_value.data.as_ref(),
    )
}
