//! Records: the AEAD framing everything after ServerHello travels in.
//!
//! A ciphertext record is `0x17 0x03 0x03 len` and an inner plaintext of
//! `content || content_type || zero padding`. The padding is what hides the
//! length of a small message, and it is why a reader strips trailing zeros
//! rather than trusting the last byte to be the type.

use aes_gcm::aead::{generic_array::GenericArray, Aead, KeyInit, Payload};
use aes_gcm::Aes128Gcm;
use chacha20poly1305::ChaCha20Poly1305;

use crate::keys::TrafficKeys;
use crate::suite::Suite;
use crate::Error;

pub const CHANGE_CIPHER_SPEC: u8 = 20;
pub const ALERT: u8 = 21;
pub const HANDSHAKE: u8 = 22;
pub const APPLICATION: u8 = 23;

pub const RECORD_OVERHEAD: usize = 5;
const MAX_PLAINTEXT: usize = 16384;

/// One direction's protection state. `seq` counts records, not bytes, and is
/// never reset for the life of the connection.
struct Direction {
    keys: TrafficKeys,
    seq: u64,
}

/// The record layer: what is read and written, with or without keys.
pub struct Records {
    read: Option<Direction>,
    write: Option<Direction>,
}

impl Records {
    pub fn new() -> Self {
        Self {
            read: None,
            write: None,
        }
    }

    pub fn install_read(&mut self, keys: TrafficKeys) {
        self.read = Some(Direction { keys, seq: 0 });
    }

    pub fn install_write(&mut self, keys: TrafficKeys) {
        self.write = Some(Direction { keys, seq: 0 });
    }

    pub fn encrypted(&self) -> bool {
        self.write.is_some()
    }

    /// A plaintext record: the ClientHello, and nothing else.
    ///
    /// The record version is 0x0301 here and 0x0303 everywhere else. RFC 8446
    /// allows exactly this, and a middlebox that sees 0x0303 on a ClientHello
    /// is entitled to take it for a 1.2 handshake.
    pub fn seal_plain(&self, content_type: u8, body: &[u8], out: &mut Vec<u8>) {
        frame(content_type, 0x01, body, out);
    }

    /// A fatal alert. In the clear before the handshake has keys, protected
    /// after: RFC 8446 §5.1 spends 0x0301 on the initial ClientHello and wants
    /// 0x0303 on every other record sent without keys.
    pub fn seal_alert(&mut self, description: u8, out: &mut Vec<u8>) -> Result<(), Error> {
        let body = [2, description];
        if self.encrypted() {
            return self.seal(ALERT, &body, out);
        }
        frame(ALERT, 0x03, &body, out);
        Ok(())
    }

    /// A protected record. `content_type` rides inside the plaintext.
    ///
    /// All of it or none of it: a seal that fails leaves `out` and the
    /// sequence number exactly as they were. A record the peer could not
    /// authenticate is worse than no record and a closed connection, and an
    /// empty record is worse than both, because it arrives as valid.
    pub fn seal(&mut self, content_type: u8, body: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        let Some(direction) = self.write.as_mut() else {
            self.seal_plain(content_type, body, out);
            return Ok(());
        };
        let mut framed = Vec::with_capacity(body.len() + RECORD_OVERHEAD + 16);
        let mut seq = direction.seq;
        for chunk in body.chunks(MAX_PLAINTEXT) {
            let mut inner = Vec::with_capacity(chunk.len() + 1);
            inner.extend_from_slice(chunk);
            inner.push(content_type);
            let record_len = inner.len() + 16;
            let mut header = [0u8; 5];
            header[0] = APPLICATION;
            header[1..3].copy_from_slice(&[0x03, 0x03]);
            header[3..].copy_from_slice(&(record_len as u16).to_be_bytes());
            let nonce = direction.keys.nonce(seq);
            let sealed = aead_seal(&direction.keys, &nonce, &inner, &header)?;
            framed.extend_from_slice(&header);
            framed.extend_from_slice(&sealed);
            seq += 1;
        }
        direction.seq = seq;
        out.extend_from_slice(&framed);
        Ok(())
    }

    /// Decrypts one record. Returns `(content_type, plaintext)` and consumes
    /// `record` from `input` by returning how many bytes it used.
    pub fn open(&mut self, input: &[u8]) -> Result<Option<(u8, Vec<u8>, usize)>, Error> {
        if input.len() < RECORD_OVERHEAD {
            return Ok(None);
        }
        let len = u16::from_be_bytes([input[3], input[4]]) as usize;
        if input.len() < RECORD_OVERHEAD + len {
            return Ok(None);
        }
        let body = &input[RECORD_OVERHEAD..RECORD_OVERHEAD + len];
        let used = RECORD_OVERHEAD + len;
        let outer = input[0];

        let Some(direction) = self.read.as_mut() else {
            return Ok(Some((outer, body.to_vec(), used)));
        };
        // A middlebox-compatibility ChangeCipherSpec arrives in the clear even
        // after keys are installed, and means nothing to a 1.3 client.
        if outer == CHANGE_CIPHER_SPEC {
            return Ok(Some((outer, body.to_vec(), used)));
        }
        if outer != APPLICATION {
            return Err(Error::new(10, "plaintext record after the handshake"));
        }
        let nonce = direction.keys.nonce(direction.seq);
        direction.seq += 1;
        let header = &input[..RECORD_OVERHEAD];
        let plain = aead_open(&direction.keys, &nonce, body, header)?;
        let end = plain
            .iter()
            .rposition(|b| *b != 0)
            .ok_or_else(|| Error::new(50, "record with no content type"))?;
        let content_type = plain[end];
        Ok(Some((content_type, plain[..end].to_vec(), used)))
    }

    pub fn is_complete(input: &[u8]) -> bool {
        input.len() >= RECORD_OVERHEAD
            && input.len() >= RECORD_OVERHEAD + u16::from_be_bytes([input[3], input[4]]) as usize
    }
}

impl Default for Records {
    fn default() -> Self {
        Self::new()
    }
}

fn aead_seal(
    keys: &TrafficKeys,
    nonce: &[u8; 12],
    inner: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let nonce = GenericArray::from_slice(nonce);
    let payload = Payload { msg: inner, aad };
    let sealed = match keys.suite {
        Suite::Aes128GcmSha256 => Aes128Gcm::new_from_slice(&keys.key)
            .map_err(|_| Error::new(80, "the traffic key does not match the suite"))?
            .encrypt(nonce, payload),
        Suite::Chacha20Poly1305Sha256 => ChaCha20Poly1305::new_from_slice(&keys.key)
            .map_err(|_| Error::new(80, "the traffic key does not match the suite"))?
            .encrypt(nonce, payload),
    };
    sealed.map_err(|_| Error::new(80, "the record could not be sealed"))
}

fn frame(content_type: u8, version: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(content_type);
    out.extend_from_slice(&[0x03, version]);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn aead_open(
    keys: &TrafficKeys,
    nonce: &[u8; 12],
    body: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let nonce = GenericArray::from_slice(nonce);
    let payload = Payload { msg: body, aad };
    let opened = match keys.suite {
        Suite::Aes128GcmSha256 => Aes128Gcm::new_from_slice(&keys.key)
            .expect("key length matches the suite")
            .decrypt(nonce, payload),
        Suite::Chacha20Poly1305Sha256 => ChaCha20Poly1305::new_from_slice(&keys.key)
            .expect("key length matches the suite")
            .decrypt(nonce, payload),
    };
    opened.map_err(|_| Error::new(20, "record failed authentication"))
}

impl Error {
    pub fn new(alert: u8, message: &'static str) -> Self {
        Self { alert, message }
    }
}
