use {
    pinocchio::{Address, ProgramResult},
    spl_programmatic_signer_interface::{error::Error, schemes::ed25519},
};

/// Verifies a strict canonical Ed25519 signature via `brine-ed25519`.
#[inline(never)]
pub fn verify(
    authority: &Address,
    signature: &ed25519::Signature,
    message_bytes: &[u8],
) -> ProgramResult {
    brine_ed25519::verify_strict(authority, signature, &[message_bytes])
        .map_err(|_| Error::InvalidSignature.into())
}
