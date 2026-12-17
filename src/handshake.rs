//! Handshake messages: building the ones a client sends, reading the ones a
//! server sends.
//!
//! A reader that trusts the lengths it reads is how a parser turns a hostile
//! server into a panic, so every length is checked against what is left.

use crate::suite::Suite;
use crate::Error;

pub const CLIENT_HELLO: u8 = 1;
pub const SERVER_HELLO: u8 = 2;
pub const NEW_SESSION_TICKET: u8 = 4;
pub const ENCRYPTED_EXTENSIONS: u8 = 8;
pub const CERTIFICATE: u8 = 11;
pub const CERTIFICATE_VERIFY: u8 = 15;
pub const FINISHED: u8 = 20;
/// A key rotation, legal at any point after the handshake (RFC 8446 §4.6.3).
pub const KEY_UPDATE: u8 = 24;

const X25519: u16 = 0x001d;

const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;
const EXT_STATUS_REQUEST: u16 = 5;

/// The server's half of a ServerHello: the version it picked and the share it
/// is using. RFC 8446 §4.1.3 says everything else belongs in
/// EncryptedExtensions, and §4.2 makes anything we did not ask for an
/// `unsupported_extension`.
const SERVER_HELLO_EXTENSIONS: [u16; 2] = [EXT_SUPPORTED_VERSIONS, EXT_KEY_SHARE];

/// What EncryptedExtensions may carry out of what this client offers: the
/// names it asked about, the groups it is willing to be told about, and the
/// protocol negotiation whose answer it is waiting for. Everything else —
/// a staple, a signature scheme, a key share — belongs in another message.
const EE_EXTENSIONS: [u16; 3] = [EXT_SERVER_NAME, EXT_SUPPORTED_GROUPS, EXT_ALPN];

/// What this client can verify. Order is preference.
const SIGNATURE_ALGORITHMS: [u16; 4] = [
    0x0804, // rsa_pss_rsae_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0403, // ecdsa_secp256r1_sha256
    0x0807, // ed25519
];

/// A bounds-checked view over a message body.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, Error> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u24(&mut self) -> Result<usize, Error> {
        let b = self.bytes(3)?;
        Ok(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize)
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.pos + n > self.buf.len() {
            return Err(Error::new(50, "handshake message ended early"));
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    /// A length-prefixed block with a `width`-byte length.
    pub fn block(&mut self, width: usize) -> Result<&'a [u8], Error> {
        let n = match width {
            1 => self.u8()? as usize,
            2 => self.u16()? as usize,
            3 => self.u24()?,
            _ => return Err(Error::new(80, "bad block width")),
        };
        self.bytes(n)
    }

    pub fn skip(&mut self, n: usize) -> Result<(), Error> {
        self.bytes(n).map(|_| ())
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

pub fn put24(out: &mut Vec<u8>, value: usize) {
    out.push((value >> 16) as u8);
    out.push((value >> 8) as u8);
    out.push(value as u8);
}

/// Frames `body` as a handshake message, header included.
pub fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(kind);
    put24(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

pub fn client_hello(
    host: &str,
    random: &[u8; 32],
    session_id: &[u8; 32],
    x25519_public: &[u8; 32],
    alpn: &[String],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(512);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    let mut suites = Vec::new();
    for suite in Suite::OFFERED {
        suites.extend_from_slice(&suite.id().to_be_bytes());
    }
    body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    body.extend_from_slice(&suites);
    body.push(1);
    body.push(0);

    let mut extensions = Vec::with_capacity(256);
    {
        let mut name = Vec::new();
        name.push(0);
        name.extend_from_slice(&(host.len() as u16).to_be_bytes());
        name.extend_from_slice(host.as_bytes());
        let mut list = Vec::new();
        list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        list.extend_from_slice(&name);
        extension(&mut extensions, EXT_SERVER_NAME, &list);
    }
    {
        let mut groups = Vec::new();
        groups.extend_from_slice(&(2u16).to_be_bytes());
        groups.extend_from_slice(&X25519.to_be_bytes());
        extension(&mut extensions, EXT_SUPPORTED_GROUPS, &groups);
    }
    {
        let mut algs = Vec::new();
        algs.extend_from_slice(&((SIGNATURE_ALGORITHMS.len() * 2) as u16).to_be_bytes());
        for alg in SIGNATURE_ALGORITHMS {
            algs.extend_from_slice(&alg.to_be_bytes());
        }
        extension(&mut extensions, EXT_SIGNATURE_ALGORITHMS, &algs);
    }
    {
        let mut list = Vec::new();
        for protocol in alpn {
            list.push(protocol.len() as u8);
            list.extend_from_slice(protocol.as_bytes());
        }
        let mut alpn_ext = Vec::new();
        alpn_ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        alpn_ext.extend_from_slice(&list);
        extension(&mut extensions, EXT_ALPN, &alpn_ext);
    }
    {
        // One version, and nothing else: a 1.3 client that also offers 1.2 has
        // to carry the whole 1.2 handshake it will never use.
        // A client's supported_versions is a vector: length byte, then the
        // versions it offers.
        extension(&mut extensions, EXT_SUPPORTED_VERSIONS, &[0x02, 0x03, 0x04]);
    }
    {
        let mut share = Vec::new();
        share.extend_from_slice(&X25519.to_be_bytes());
        share.extend_from_slice(&(x25519_public.len() as u16).to_be_bytes());
        share.extend_from_slice(x25519_public);
        let mut list = Vec::new();
        list.extend_from_slice(&(share.len() as u16).to_be_bytes());
        list.extend_from_slice(&share);
        extension(&mut extensions, EXT_KEY_SHARE, &list);
    }

    {
        // status_request: ask the server to staple its OCSP response. The body
        // is the type (ocsp), an empty responder list and no request
        // extensions, which is a client with no preference about who answers.
        extension(
            &mut extensions,
            EXT_STATUS_REQUEST,
            &[0x01, 0x00, 0x00, 0x00, 0x00],
        );
    }

    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    message(CLIENT_HELLO, &body)
}

fn extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

pub struct ServerHello {
    pub suite: Suite,
    pub public_key: Vec<u8>,
}

/// Reads a ServerHello, refusing the fields RFC 8446 §4.1.3 gives the client a
/// job to check: `legacy_version` is 0x0303 in every TLS 1.3 hello, the session
/// id we sent has to come back unchanged, and `legacy_compression_method` MUST
/// be zero.
pub fn parse_server_hello(body: &[u8], session_id: &[u8]) -> Result<ServerHello, Error> {
    let mut r = Reader::new(body);
    let legacy_version = r.u16()?;
    if legacy_version != 0x0303 {
        return Err(Error::new(
            70,
            "server did not send 0x0303 as legacy_version",
        ));
    }
    r.skip(32)?;
    if r.block(1)? != session_id {
        return Err(Error::new(47, "server did not echo our session id"));
    }
    let suite_id = r.u16()?;
    if r.u8()? != 0 {
        return Err(Error::new(47, "server selected a compression method"));
    }
    let suite =
        Suite::from_id(suite_id).ok_or(Error::new(40, "server chose a suite we did not offer"))?;

    let mut version = 0u16;
    let mut public_key = Vec::new();
    for (kind, data) in extensions(r.block(2)?, &SERVER_HELLO_EXTENSIONS)? {
        match kind {
            EXT_SUPPORTED_VERSIONS => version = Reader::new(data).u16()?,
            EXT_KEY_SHARE => {
                let mut share = Reader::new(data);
                let group = share.u16()?;
                if group != X25519 {
                    return Err(Error::new(
                        40,
                        "server chose a key exchange group we did not offer",
                    ));
                }
                public_key = share.block(2)?.to_vec();
            }
            _ => {}
        }
    }
    if version != 0x0304 {
        return Err(Error::new(70, "server did not select TLS 1.3"));
    }
    if public_key.len() != 32 {
        // A HelloRetryRequest is a ServerHello with a special random; this
        // client offers one group and one share, so the only honest answer is
        // to say so rather than pretend.
        return Err(Error::new(40, "server asked for another key share"));
    }
    Ok(ServerHello { suite, public_key })
}

/// Walks an extension block, refusing what RFC 8446 §4.2 forbids: a type that
/// appears twice in one block, which a parser that kept the last value would
/// silently accept, and a response to an extension this client never sent.
fn extensions<'a>(block: &'a [u8], allowed: &[u16]) -> Result<Vec<(u16, &'a [u8])>, Error> {
    let mut reader = Reader::new(block);
    let mut seen: Vec<u16> = Vec::new();
    let mut out = Vec::new();
    while reader.remaining() > 0 {
        let kind = reader.u16()?;
        let data = reader.block(2)?;
        if !allowed.contains(&kind) {
            return Err(Error::new(
                110,
                "the server sent an extension we did not offer",
            ));
        }
        if seen.contains(&kind) {
            return Err(Error::new(47, "the server sent the same extension twice"));
        }
        seen.push(kind);
        out.push((kind, data));
    }
    Ok(out)
}

/// Reads EncryptedExtensions, returning the protocol the server selected from
/// ALPN when it selected one.
pub fn parse_encrypted_extensions(body: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let mut r = Reader::new(body);
    let block = r.block(2)?;
    let mut selected = None;
    for (kind, data) in extensions(block, &EE_EXTENSIONS)? {
        if kind == EXT_ALPN {
            selected = Some(alpn_protocol(data)?);
        }
    }
    Ok(selected)
}

/// The one ProtocolName a server puts in ALPN. RFC 7301 §3.1 allows exactly
/// one in the server's answer, so two is a protocol error rather than a list
/// to pick from.
fn alpn_protocol(data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut r = Reader::new(data);
    let mut list = Reader::new(r.block(2)?);
    let name = list.block(1)?;
    if name.is_empty() || list.remaining() > 0 {
        return Err(Error::new(
            47,
            "the server's ALPN answer is not one protocol",
        ));
    }
    Ok(name.to_vec())
}

/// The protocol this crate speaks. `Config.alpn` is what the client offers, but
/// the caller writes HTTP/1.1 into the stream either way.
pub const HTTP_1_1: &[u8] = b"http/1.1";

/// RFC 7301 §3.2: the selected protocol is definitive for the connection. It
/// has to be one this client offered, and it has to be the one this crate can
/// speak — a server that answers `h2` hands the caller a stream it will write
/// HTTP/1.1 into and the peer will parse as something else.
pub fn check_alpn(offered: &[String], selected: Option<&[u8]>) -> Result<(), Error> {
    if offered.is_empty() {
        return Ok(());
    }
    let Some(selected) = selected else {
        return Err(Error::new(120, "the server did not negotiate ALPN"));
    };
    if !offered
        .iter()
        .any(|protocol| protocol.as_bytes() == selected)
    {
        return Err(Error::new(
            120,
            "the server selected an ALPN protocol we did not offer",
        ));
    }
    if selected != HTTP_1_1 {
        return Err(Error::new(
            120,
            "the server selected an ALPN protocol we do not speak",
        ));
    }
    Ok(())
}

pub struct CertificateEntry {
    pub der: Vec<u8>,
    /// The OCSP response the server stapled for this certificate, if any.
    pub staple: Option<Vec<u8>>,
}

pub fn parse_certificate(body: &[u8]) -> Result<Vec<CertificateEntry>, Error> {
    let mut r = Reader::new(body);
    r.block(1)?;
    let mut list = Reader::new(r.block(3)?);
    let mut chain = Vec::new();
    while list.remaining() > 0 {
        let der = list.block(3)?.to_vec();
        let mut extensions = Reader::new(list.block(2)?);
        let mut staple = None;
        while extensions.remaining() > 0 {
            let kind = extensions.u16()?;
            let data = extensions.block(2)?;
            if kind == EXT_STATUS_REQUEST {
                staple = Some(parse_staple(data)?);
            }
        }
        chain.push(CertificateEntry { der, staple });
    }
    if chain.is_empty() {
        return Err(Error::new(42, "server sent no certificate"));
    }
    Ok(chain)
}

/// CertificateStatus { status_type, response<1..2^24-1> }, of which only OCSP
/// means anything here.
fn parse_staple(data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut r = Reader::new(data);
    if r.u8()? != 1 {
        return Err(Error::new(
            42,
            "the server stapled something that is not OCSP",
        ));
    }
    Ok(r.block(3)?.to_vec())
}

pub struct CertificateVerify {
    pub algorithm: u16,
    pub signature: Vec<u8>,
}

pub fn parse_certificate_verify(body: &[u8]) -> Result<CertificateVerify, Error> {
    let mut r = Reader::new(body);
    let algorithm = r.u16()?;
    let signature = r.block(2)?.to_vec();
    Ok(CertificateVerify {
        algorithm,
        signature,
    })
}

/// The bytes a CertificateVerify signature covers, per RFC 8446 §4.4.3.
pub fn signed_content(transcript: &[u8; 32]) -> Vec<u8> {
    let mut out = vec![0x20u8; 64];
    out.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    out.push(0);
    out.extend_from_slice(transcript);
    out
}
