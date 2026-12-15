//! The cipher suites this client offers.
//!
//! Both hash with SHA-256, which is why the key schedule can assume one hash
//! and one transcript. Offering two suites is not decoration: a server that
//! cannot do AES in hardware picks ChaCha20, and a client that only offers one
//! of them is a client some origins refuse.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    Aes128GcmSha256,
    Chacha20Poly1305Sha256,
}

impl Suite {
    pub const OFFERED: [Suite; 2] = [Suite::Aes128GcmSha256, Suite::Chacha20Poly1305Sha256];

    pub fn id(self) -> u16 {
        match self {
            Suite::Aes128GcmSha256 => 0x1301,
            Suite::Chacha20Poly1305Sha256 => 0x1303,
        }
    }

    pub fn from_id(id: u16) -> Option<Suite> {
        match id {
            0x1301 => Some(Suite::Aes128GcmSha256),
            0x1303 => Some(Suite::Chacha20Poly1305Sha256),
            _ => None,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Suite::Aes128GcmSha256 => 16,
            Suite::Chacha20Poly1305Sha256 => 32,
        }
    }
}
