mod ed25519;

use {
    pinocchio::{Address, ProgramResult},
    spl_programmatic_signer_interface::{
        schemes::{Scheme, SchemeSignature},
        verifier::ED25519_VERIFIER_ID,
    },
};

/// Returns the verifier program whose address namespaces `scheme`'s programmatic signers.
#[inline]
pub fn verifier_id(scheme: Scheme) -> &'static Address {
    match scheme {
        Scheme::Ed25519 => &ED25519_VERIFIER_ID,
    }
}

/// Dispatches offchain signature verification to the internal module matching `signature`.
#[inline]
pub fn verify_signature(
    authority: &Address,
    signature: &SchemeSignature<'_>,
    message_bytes: &[u8],
) -> ProgramResult {
    match signature {
        SchemeSignature::Ed25519(sig) => ed25519::verify(authority, sig, message_bytes),
    }
}
