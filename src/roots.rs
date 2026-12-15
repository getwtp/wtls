//! The trusted issuers a chain has to end at.
//!
//! An anchor is a whole DER value: the encoded name, and the encoded
//! subjectPublicKeyInfo, because that is what a certificate carries and the
//! comparison is exact. `webpki-roots` ships the *contents* of those two
//! values, so they are wrapped back into a SEQUENCE here; a store entry kept as
//! bare contents never matches the certificate it is supposed to trust.

use x509_parser::prelude::*;

use crate::Error;

/// A trusted issuer: the name it signs under, and the key to check with.
pub(crate) struct Anchor {
    pub(crate) subject: Vec<u8>,
    pub(crate) spki: Vec<u8>,
}

pub struct Roots {
    pub(crate) anchors: Vec<Anchor>,
}

impl Roots {
    /// The Mozilla root store, as `webpki-roots` ships it.
    pub fn webpki() -> Self {
        let anchors = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .map(|anchor| Anchor {
                subject: sequence(anchor.subject.as_ref()),
                spki: sequence(anchor.subject_public_key_info.as_ref()),
            })
            .collect();
        Self { anchors }
    }

    /// Anchors from certificates, which is how a test pins its own root.
    pub fn from_certs(certs: impl IntoIterator<Item = Vec<u8>>) -> Result<Self, Error> {
        let mut anchors = Vec::new();
        for der in certs {
            let (_, cert) =
                parse_x509_certificate(&der).map_err(|_| Error::new(42, "root did not parse"))?;
            anchors.push(Anchor {
                subject: cert.tbs_certificate.subject.as_raw().to_vec(),
                spki: cert.tbs_certificate.subject_pki.raw.to_vec(),
            });
        }
        Ok(Self { anchors })
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}

/// Wrap DER contents in the SEQUENCE header they belong to.
fn sequence(contents: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(contents.len() + 3);
    out.push(0x30);
    let length = contents.len();
    if length < 0x80 {
        out.push(length as u8);
    } else if length <= 0xff {
        out.push(0x81);
        out.push(length as u8);
    } else {
        out.push(0x82);
        out.push((length >> 8) as u8);
        out.push((length & 0xff) as u8);
    }
    out.extend_from_slice(contents);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The total length of the DER value at the front of `bytes`, header
    /// included, so a buffer that is exactly one value reports its own length.
    fn value_len(bytes: &[u8]) -> Option<usize> {
        let (tag, rest) = bytes.split_first()?;
        if *tag != 0x30 {
            return None;
        }
        let (first, rest) = rest.split_first()?;
        let (length, header) = if *first < 0x80 {
            (*first as usize, 2)
        } else {
            let count = (*first & 0x7f) as usize;
            if count == 0 || count > 2 || rest.len() < count {
                return None;
            }
            let length = rest[..count]
                .iter()
                .fold(0usize, |acc, byte| (acc << 8) | *byte as usize);
            (length, 2 + count)
        };
        Some(header + length)
    }

    /// An anchor kept as bare contents never matches the certificate it is
    /// meant to trust: the certificate carries the header and the store does
    /// not. Every anchor has to be one whole DER value.
    #[test]
    fn anchors_are_whole_der_values() {
        let roots = Roots::webpki();
        assert!(!roots.is_empty());
        for anchor in &roots.anchors {
            assert_eq!(value_len(&anchor.subject), Some(anchor.subject.len()));
            assert_eq!(value_len(&anchor.spki), Some(anchor.spki.len()));
        }
    }

    #[test]
    fn sequence_covers_every_length_form() {
        for length in [0usize, 1, 0x7f, 0x80, 0xff, 0x100, 0x1234] {
            let contents = vec![7u8; length];
            let wrapped = sequence(&contents);
            assert_eq!(value_len(&wrapped), Some(wrapped.len()));
            assert!(wrapped.ends_with(&contents));
        }
    }
}
