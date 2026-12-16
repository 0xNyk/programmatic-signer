//! Client helpers for signing execution messages with each supported scheme.
//!
//! Verification happens in the scheme's verifier program (see [`crate::verifier`]).

pub mod ed25519;
