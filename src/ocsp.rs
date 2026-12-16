//! Stapled OCSP: what the CA says about this certificate, right now.
//!
//! A response is worth exactly what its signature is worth, so nothing here is
//! believed before the responder's key has checked it: the issuer's own key, or
//! a responder certificate the issuer signed and marked for OCSP signing.
//!
//! The policy is the browsers': a response that says "revoked" fails the
//! handshake; a response that cannot be read, has expired, or belongs to another
//! certificate is ignored, exactly like no staple at all. What is deliberately
//! not done is fetching — a proxy does not open a second connection to ask a CA
//! — so a server that staples nothing is not checked, which is the gap the
//! README names rather than hides.

use sha1::{Digest, Sha1};
use x509_parser::prelude::*;

use crate::der::{one, Reader, Tlv};
use crate::verify::{verify_certificate, verify_signed, OID_SHA1};

/// What a staple means for the connection.
pub enum Status {
    /// The CA says the certificate is fine.
    Good,
    /// The CA says it is revoked.
    Revoked,
    /// Nothing can be concluded: treat it as if the server had stapled nothing.
    Unusable(&'static str),
}

/// The issuer of the certificate a staple is about, however the verifier came
/// to know it: the next certificate on the path, or a trust anchor that keeps
/// only the name and the key of the root that signed the last one. A CertID
/// hashes the name and the key, and the signature is checked with the key, so
/// those three fields are all a response needs.
pub struct Issuer<'a> {
    subject: &'a [u8],
    spki: &'a [u8],
    key: &'a [u8],
}

impl<'a> Issuer<'a> {
    pub fn certificate(cert: &'a X509Certificate<'_>) -> Self {
        Self {
            subject: cert.tbs_certificate.subject.as_raw(),
            spki: cert.tbs_certificate.subject_pki.raw,
            key: cert
                .tbs_certificate
                .subject_pki
                .subject_public_key
                .data
                .as_ref(),
        }
    }

    /// The same three fields, cut out of the DER a trust anchor is held as: the
    /// encoded subject name, and the subjectPublicKeyInfo the key hash is taken
    /// from. A key that is not one whole SPKI is not an issuer.
    pub fn anchor(subject: &'a [u8], spki: &'a [u8]) -> Option<Self> {
        let body = one(spki, 0x30)?;
        let mut fields = Reader::new(body.contents);
        fields.expect(0x30)?;
        let bits = fields.expect(0x03)?;
        let (unused, key) = bits.contents.split_first()?;
        if *unused != 0 {
            return None;
        }
        Some(Self { subject, spki, key })
    }
}

/// id-pkix-ocsp-basic, the only response type worth reading.
const OCSP_BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

/// Reads one stapled response, and says what it means for `leaf`.
pub fn status(staple: &[u8], leaf: &X509Certificate, issuer: &Issuer, now_millis: u64) -> Status {
    match read(staple, leaf, issuer, now_millis) {
        Ok(status) => status,
        Err(reason) => Status::Unusable(reason),
    }
}

fn read(
    staple: &[u8],
    leaf: &X509Certificate,
    issuer: &Issuer,
    now: u64,
) -> Result<Status, &'static str> {
    let response = one(staple, 0x30).ok_or("the staple is not one DER sequence")?;
    let mut parts = Reader::new(response.contents);

    let code = parts.next().ok_or("the staple has no response status")?;
    if code.tag != 0x0a || code.contents != [0] {
        return Err("the responder did not answer");
    }

    let bytes = parts.expect(0xa0).ok_or("the staple carries no response")?;
    let response_bytes = one(bytes.contents, 0x30).ok_or("the response is not a sequence")?;
    let mut fields = Reader::new(response_bytes.contents);
    let kind = fields.expect(0x06).ok_or("the response has no type")?;
    if kind.contents != OCSP_BASIC {
        return Err("the response is not a basic OCSP response");
    }
    let body = fields.expect(0x04).ok_or("the response has no body")?;
    let basic = one(body.contents, 0x30).ok_or("the response body is not a sequence")?;

    let mut parts = Reader::new(basic.contents);
    let data = parts.expect(0x30).ok_or("the response has no data")?;
    let algorithm = parts.expect(0x30).ok_or("the response has no algorithm")?;
    let algorithm = algorithm_oid(algorithm)?;
    let signature = parts.expect(0x03).ok_or("the response is unsigned")?;
    let signature = signature_bits(signature)?;
    let certs = parts.expect(0xa0);

    // The signature covers the encoded tbsResponseData, so it is checked before
    // any field of it is believed.
    let key = responder(certs, issuer, now).unwrap_or_else(|| issuer.spki.to_vec());
    verify_signed(&key, algorithm, data.encoded, signature)
        .map_err(|_| "the response signature did not verify")?;

    let mut fields = Reader::new(data.contents);
    let first = fields.next().ok_or("the response data is empty")?;
    let responder_id = if first.tag == 0xa0 {
        fields.next().ok_or("the response names no responder")?
    } else {
        first
    };
    if responder_id.tag != 0xa1 && responder_id.tag != 0xa2 {
        return Err("the response names no responder");
    }
    let produced = fields
        .expect(0x18)
        .ok_or("the response has no produced time")?;
    generalized_time(produced.contents).ok_or("the produced time does not parse")?;
    let responses = fields
        .expect(0x30)
        .ok_or("the response lists no certificate")?;

    single(responses.contents, leaf, issuer, now)
}

/// The single response about `leaf`, if the response carries one.
fn single(
    responses: &[u8],
    leaf: &X509Certificate,
    issuer: &Issuer,
    now: u64,
) -> Result<Status, &'static str> {
    let mut reader = Reader::new(responses);
    while let Some(entry) = reader.expect(0x30) {
        let mut fields = Reader::new(entry.contents);
        let cert_id = fields
            .expect(0x30)
            .ok_or("a response has no certificate id")?;
        if !identifies(cert_id, leaf, issuer)? {
            continue;
        }
        let status = fields.next().ok_or("a response has no status")?;
        let this_update = fields.expect(0x18).ok_or("a response has no thisUpdate")?;
        let next_update = fields.expect(0xa0);

        let this = generalized_time(this_update.contents).ok_or("thisUpdate does not parse")?;
        if this > now as i64 {
            return Err("the response is from the future");
        }
        let next = next_update.ok_or("the response has no nextUpdate")?;
        let next = one(next.contents, 0x18).ok_or("nextUpdate does not parse")?;
        let next = generalized_time(next.contents).ok_or("nextUpdate does not parse")?;
        if now as i64 > next {
            return Err("the response has expired");
        }

        return Ok(match status.tag {
            0x80 => Status::Good,
            0xa1 => Status::Revoked,
            _ => Status::Unusable("the responder does not know this certificate"),
        });
    }
    Err("the response is about another certificate")
}

/// Does this CertID name the leaf, issued by this issuer?
fn identifies(
    cert_id: Tlv<'_>,
    leaf: &X509Certificate,
    issuer: &Issuer,
) -> Result<bool, &'static str> {
    let mut fields = Reader::new(cert_id.contents);
    let algorithm = fields.expect(0x30).ok_or("a cert id has no algorithm")?;
    let algorithm = algorithm_oid(algorithm)?;
    if algorithm != OID_SHA1 {
        return Err("the response hashes the issuer with something other than SHA-1");
    }
    let name_hash = fields.expect(0x04).ok_or("a cert id has no name hash")?;
    let key_hash = fields.expect(0x04).ok_or("a cert id has no key hash")?;
    let serial = fields.expect(0x02).ok_or("a cert id has no serial")?;

    let mut wanted = serial.contents;
    while wanted.len() > 1 && wanted[0] == 0 {
        wanted = &wanted[1..];
    }
    let mut have = leaf.tbs_certificate.raw_serial();
    while have.len() > 1 && have[0] == 0 {
        have = &have[1..];
    }
    if wanted != have {
        return Ok(false);
    }
    let name = Sha1::digest(issuer.subject);
    if name_hash.contents != name.as_slice() {
        return Ok(false);
    }
    let key = Sha1::digest(issuer.key);
    Ok(key_hash.contents == key.as_slice())
}

/// The key to check the response with, when the responder is a delegated
/// certificate: one this issuer signed to sign OCSP answers.
fn responder(certs: Option<Tlv<'_>>, issuer: &Issuer, now: u64) -> Option<Vec<u8>> {
    let list = one(certs?.contents, 0x30)?;
    let mut reader = Reader::new(list.contents);
    while let Some(entry) = reader.expect(0x30) {
        let Ok((_, cert)) = parse_x509_certificate(entry.encoded) else {
            continue;
        };
        if !delegated(&cert, issuer, now) {
            continue;
        }
        return Some(cert.tbs_certificate.subject_pki.raw.to_vec());
    }
    None
}

/// Is this certificate a responder this issuer delegated to? A name is not a
/// delegation: any CA's distinguished name is public, so it proves nothing about
/// who holds the key. All of it has to hold — the issuer's name in the issuer
/// field, the issuer's signature on the certificate, the OCSP-signing usage, an
/// end entity rather than a CA, and a validity window around now.
fn delegated(cert: &X509Certificate, issuer: &Issuer, now: u64) -> bool {
    if cert.tbs_certificate.issuer.as_raw() != issuer.subject {
        return false;
    }
    let signs_ocsp = cert
        .extended_key_usage()
        .ok()
        .flatten()
        .map(|usage| usage.value.ocsp_signing)
        .unwrap_or(false);
    if !signs_ocsp {
        return false;
    }
    // RFC 6960 §4.2.2.2: the responder is an end entity the issuing CA
    // authorises for this, never a CA in its own right.
    let is_ca = match cert.basic_constraints() {
        Ok(Some(constraints)) => constraints.value.ca,
        Ok(None) => false,
        Err(_) => return false,
    };
    if is_ca {
        return false;
    }
    let may_sign = match cert.key_usage() {
        Ok(Some(usage)) => usage.value.digital_signature(),
        Ok(None) => true,
        Err(_) => return false,
    };
    if !may_sign {
        return false;
    }
    let valid = cert.validity();
    let from = valid.not_before.timestamp() * 1000;
    let until = valid.not_after.timestamp() * 1000;
    if (now as i128) < from as i128 || (now as i128) > until as i128 {
        return false;
    }
    verify_certificate(issuer.spki, cert).is_ok()
}

/// The algorithm identifier's OID, as its DER contents.
fn algorithm_oid(tlv: Tlv<'_>) -> Result<&[u8], &'static str> {
    let mut fields = Reader::new(tlv.contents);
    let oid = fields.expect(0x06).ok_or("an algorithm has no OID")?;
    Ok(oid.contents)
}

/// The signature out of a BIT STRING, which has to be whole bytes.
fn signature_bits(tlv: Tlv<'_>) -> Result<&[u8], &'static str> {
    let (unused, bits) = tlv.contents.split_first().ok_or("the signature is empty")?;
    if *unused != 0 {
        return Err("the signature is not whole bytes");
    }
    Ok(bits)
}

/// A GeneralizedTime, as milliseconds since the epoch. UTC only: a response
/// with an offset is one this reader will not pretend to understand.
fn generalized_time(contents: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(contents).ok()?;
    let text = text.strip_suffix('Z')?;
    let seconds = text.split('.').next()?;
    if seconds.len() != 14 || !seconds.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let field = |at: usize| seconds[at..at + 2].parse::<i64>().ok();
    let year = seconds[0..4].parse::<i64>().ok()?;
    let month = field(4)?;
    let day = field(6)?;
    let hour = field(8)?;
    let minute = field(10)?;
    let second = field(12)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some((days * 86_400 + hour * 3_600 + minute * 60 + second) * 1000)
}

/// Days since 1970-01-01 for a civil date, by Howard Hinnant's algorithm: exact
/// for every date the Gregorian calendar has, which is every date in a
/// certificate.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generalized_time_is_milliseconds_since_the_epoch() {
        assert_eq!(generalized_time(b"19700101000000Z"), Some(0));
        assert_eq!(
            generalized_time(b"20261215160000Z"),
            Some(1_797_350_400_000)
        );
        assert_eq!(
            generalized_time(b"20261215160000.500Z"),
            Some(1_797_350_400_000)
        );
    }

    #[test]
    fn a_time_that_is_not_utc_or_not_a_time_is_refused() {
        assert_eq!(generalized_time(b"20261215160000+0100"), None);
        assert_eq!(generalized_time(b"20261315160000Z"), None);
        assert_eq!(generalized_time(b"2026"), None);
    }
}
