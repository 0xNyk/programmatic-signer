//! Stateless Ed25519 verifier for the SPL Programmatic Signer program.
//!
//! Implements `Verify` from [`spl_programmatic_signer_interface::verifier`]. The authority's
//! address is its Ed25519 public key, so the account itself is never read, and nothing is
//! written. Signatures are checked with strict canonical checks via `brine-ed25519`.
#![no_std]

use {
    pinocchio::{
        AccountView, Address, ProgramResult, error::ProgramError, no_allocator,
        nostd_panic_handler, program_entrypoint,
    },
    spl_programmatic_signer_interface::{
        error::Error, schemes::ed25519::Signature, verifier::VerifyData,
    },
};

program_entrypoint!(process_instruction);
// Nothing allocates: verification reads borrowed instruction data
no_allocator!();
nostd_panic_handler!();

/// Verifies an Ed25519 signature by `accounts[0]`'s address over the message in `data`.
fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let [authority, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let VerifyData { signature, message } =
        VerifyData::parse(data).ok_or(ProgramError::InvalidInstructionData)?;
    let signature: &Signature = signature
        .try_into()
        .map_err(|_| ProgramError::InvalidInstructionData)?;

    brine_ed25519::verify_strict(authority.address(), signature, &[message])
        .map_err(|_| Error::InvalidSignature.into())
}
