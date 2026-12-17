//! TLS 1.3, written here.
//!
//! The relay never sees plaintext: the handshake and every record happen above
//! WTP, in the client. `client/` gets that from `rustls`, which is a fine
//! choice for a native binary. The browser path cannot: `rustls` with `ring`
//! does not compile for `wasm32-unknown-unknown` (no `SecureRandom`, no clock),
//! and the ways around it are either a `wasm-bindgen` toolchain in a build that
//! has none or a pre-release crypto provider in the TLS path.
//!
//! So this crate is the protocol, written from scratch, over primitives from
//! RustCrypto: SHA-256, HKDF, AES-GCM, ChaCha20-Poly1305, X25519, ECDSA, RSA
//! and Ed25519 verification. Pure Rust, no C toolchain, no JavaScript glue.
//!
//! What that buys besides portability: the ClientHello is ours, which is the
//! fingerprint work in `docs/v2-plan.md` §B4 rather than something inherited
//! from a library.
//!
//! What is deliberately absent, for now:
//!
//! - TLS 1.2. One version, one code path.
//! - Session resumption and 0-RTT.
//! - HelloRetryRequest: the client offers X25519 and P-256 key shares up front,
//!   and a server that still wants another group is refused with a clear error.
//! - Renegotiation (1.3 has none) and certificate compression.
//! - Fetching revocation: a stapled OCSP response is asked for and checked, but
//!   a proxy does not open a second connection to a CA, so a server that
//!   staples nothing is not checked. That is the honest gap, not a hidden one.
//!
//! The state machine obeys the same rule as the translator: the host owns time,
//! randomness and I/O. Nothing here reads a clock or a socket.

#![deny(clippy::all)]

pub mod abi;
pub mod chain;
pub mod keys;
pub mod ocsp;
pub mod record;
pub mod roots;
pub mod suite;
pub mod verify;

#[cfg(target_arch = "wasm32")]
mod wasm;

mod client;
mod der;
mod handshake;

pub use client::{Client, Config, Source, State, APP_QUEUE_CAP};
pub use roots::Roots;
pub use suite::Suite;
pub use verify::Verifier;

/// A protocol error. `alert` is the description the peer is sent when the
/// connection aborts over this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub alert: u8,
    pub message: &'static str,
}
