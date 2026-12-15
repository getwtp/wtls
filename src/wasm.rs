//! Randomness, on wasm.
//!
//! A few crates underneath this one (p256, and the AEAD crates' `rand_core`)
//! carry a `getrandom` dependency they only use for key *generation*, which
//! this crate never does: key material arrives through [`Config::source`],
//! which the host fills, and that is the only randomness in a handshake.
//!
//! But `getrandom` refuses to compile for `wasm32-unknown-unknown` without an
//! answer, so this module gives it one: an error. Anything that asks for
//! platform randomness through this path fails loudly instead of being handed
//! a key its author did not expect.
//!
//! [`Config::source`]: crate::Config::source

/// Registered as `getrandom`'s backend for this target.
fn unavailable(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

getrandom::register_custom_getrandom!(unavailable);
