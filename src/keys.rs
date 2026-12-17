//! The TLS 1.3 key schedule.
//!
//! HKDF over SHA-256, in the order RFC 8446 §7.1 defines it. Every label is
//! built here rather than at the call sites, because a label with a typo is a
//! handshake that fails at the Finished MAC with nothing to say about why.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::suite::Suite;

pub const HASH_LEN: usize = 32;
pub type Hash = [u8; HASH_LEN];

/// A direction's key and IV for one phase. The IV is the AEAD nonce base; the
/// record sequence number is XORed into its last bytes.
///
/// The traffic secret they were expanded from travels with them: a `KeyUpdate`
/// derives the next generation from that secret, and a key and an IV cannot be
/// turned back into one (RFC 8446 §7.2).
#[derive(Clone)]
pub struct TrafficKeys {
    pub key: Vec<u8>,
    pub iv: [u8; 12],
    pub suite: Suite,
    secret: Hash,
}

impl TrafficKeys {
    /// Nonce for `seq`: the IV with the sequence number XORed into its end.
    pub fn nonce(&self, seq: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&nonce[4..]);
        nonce[4..].copy_from_slice(&(u64::from_be_bytes(tail) ^ seq).to_be_bytes());
        nonce
    }

    /// The next generation: `application_traffic_secret_N+1` and the keys it
    /// opens. A `KeyUpdate` is a legal message at any point after the handshake
    /// and rotating keys is what a long-lived connection does.
    pub fn next(&self) -> TrafficKeys {
        let mut secret = Hash::default();
        expand_label(&self.secret, "traffic upd", &[], &mut secret);
        derive_keys(&secret, self.suite)
    }
}

pub fn hash(data: &[u8]) -> Hash {
    let mut out = Hash::default();
    out.copy_from_slice(&Sha256::digest(data));
    out
}

pub fn extract(salt: &[u8], ikm: &[u8]) -> Hash {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = Hash::default();
    out.copy_from_slice(&prk);
    out
}

/// HKDF-Expand-Label, with the "tls13 " prefix every 1.3 label carries.
pub fn expand_label(secret: &[u8], label: &str, context: &[u8], out: &mut [u8]) {
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(full.len() + context.len() + 4);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    Hkdf::<Sha256>::from_prk(secret)
        .expect("a traffic secret is a valid PRK")
        .expand(&info, out)
        .expect("output is at most 255 * 32 bytes");
}

pub fn derive_secret(secret: &[u8], label: &str, transcript: &Hash) -> Hash {
    let mut out = Hash::default();
    expand_label(secret, label, transcript, &mut out);
    out
}

pub fn derive_keys(secret: &[u8], suite: Suite) -> TrafficKeys {
    let mut iv = [0u8; 12];
    let mut key = vec![0u8; suite.key_len()];
    expand_label(secret, "key", &[], &mut key);
    expand_label(secret, "iv", &[], &mut iv);
    // A traffic secret is one hash long; a shorter one is not a secret, and
    // keeping a partial one would derive a generation the peer does not have.
    let mut kept = Hash::default();
    kept.copy_from_slice(secret);
    TrafficKeys {
        key,
        iv,
        suite,
        secret: kept,
    }
}

/// Finished: HMAC over the transcript with the phase's finished key.
pub fn finished(secret: &[u8], transcript: &Hash) -> Hash {
    let mut key = [0u8; HASH_LEN];
    expand_label(secret, "finished", &[], &mut key);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("hmac takes any key length");
    mac.update(transcript);
    let mut out = Hash::default();
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// The secrets a handshake produces, in the order RFC 8446 hands them out.
#[derive(Default)]
pub struct Schedule {
    early: Hash,
    handshake: Hash,
    master: Hash,
    client_handshake: Hash,
    server_handshake: Hash,
}

impl Schedule {
    pub fn new() -> Self {
        let zeros = [0u8; HASH_LEN];
        Self {
            early: extract(&zeros, &zeros),
            handshake: zeros,
            master: zeros,
            client_handshake: zeros,
            server_handshake: zeros,
        }
    }

    /// After the key exchange: handshake secrets, and both handshake keys.
    pub fn handshake(
        &mut self,
        shared: &[u8],
        transcript: &Hash,
        suite: Suite,
    ) -> (TrafficKeys, TrafficKeys) {
        let derived = derive_secret(&self.early, "derived", &hash(&[]));
        self.handshake = extract(&derived, shared);
        self.client_handshake = derive_secret(&self.handshake, "c hs traffic", transcript);
        self.server_handshake = derive_secret(&self.handshake, "s hs traffic", transcript);
        (
            derive_keys(&self.client_handshake, suite),
            derive_keys(&self.server_handshake, suite),
        )
    }

    /// After the server's Finished: the application secrets.
    pub fn application(&mut self, transcript: &Hash, suite: Suite) -> (TrafficKeys, TrafficKeys) {
        let derived = derive_secret(&self.handshake, "derived", &hash(&[]));
        self.master = extract(&derived, &[0u8; HASH_LEN]);
        (
            derive_keys(
                &derive_secret(&self.master, "c ap traffic", transcript),
                suite,
            ),
            derive_keys(
                &derive_secret(&self.master, "s ap traffic", transcript),
                suite,
            ),
        )
    }

    pub fn client_finished(&self, transcript: &Hash) -> Hash {
        finished(&self.client_handshake, transcript)
    }

    pub fn server_finished(&self, transcript: &Hash) -> Hash {
        finished(&self.server_handshake, transcript)
    }
}
