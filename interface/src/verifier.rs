//! The contract between the programmatic signer program and a signature verifier program.
//!
//! A verifier program checks offchain signatures for one signature scheme. It holds no state the
//! programmatic signer depends on and writes nothing: `Execute` invokes it once per authority
//! signature, and the CPI either succeeds (the signature is valid) or fails the transaction.
//!
//! ```text
//! Verify:  data:     signature_len (u16 LE) || signature || message
//!          accounts: [authority (read-only, not a signer)]
//! ```
//!
//! `message` is the serialized `v1::Message` the authority signed. How a verifier reads the
//! authority's public key is its own business: Ed25519 uses the account address, while a scheme
//! whose keys do not fit in an address can read them from an account it owns.

#[cfg(feature = "client")]
use solana_instruction::{AccountMeta, Instruction as SolanaInstruction};
use {alloc::vec::Vec, solana_address::Address, solana_program_error::ProgramError};

/// Program ID of the Ed25519 verifier program.
///
/// Placeholder address with no known keypair, used for prototyping only.
pub const ED25519_VERIFIER_ID: Address =
    solana_address::address!("PgEd25519Verifier11111111111111111111111111");

/// Byte length of the `signature_len` prefix in `Verify` data.
pub const SIGNATURE_LEN_PREFIX: usize = core::mem::size_of::<u16>();

/// Parsed `Verify` instruction data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyData<'a> {
    /// Offchain signature, in the verifier's scheme-specific encoding.
    pub signature: &'a [u8],
    /// Serialized `v1::Message` the signature is over.
    pub message: &'a [u8],
}

impl<'a> VerifyData<'a> {
    /// Splits `Verify` data into its signature and message.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let (len, rest) = data.split_first_chunk::<SIGNATURE_LEN_PREFIX>()?;
        let (signature, message) = rest.split_at_checked(usize::from(u16::from_le_bytes(*len)))?;
        Some(Self { signature, message })
    }

    /// Writes `Verify` data for `signature` over `message` into `out`, replacing its contents.
    ///
    /// Reuses `out`'s allocation so callers can verify several signatures without allocating
    /// again on a bump heap.
    pub fn write(signature: &[u8], message: &[u8], out: &mut Vec<u8>) -> Result<(), ProgramError> {
        let len = u16::try_from(signature.len()).map_err(|_| ProgramError::InvalidArgument)?;
        out.clear();
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(signature);
        out.extend_from_slice(message);
        Ok(())
    }
}

/// Builds a `Verify` instruction for `verifier`, checking `signature` by `authority` over
/// `message`.
#[cfg(feature = "client")]
pub fn verify(
    verifier: &Address,
    authority: &Address,
    signature: &[u8],
    message: &[u8],
) -> Result<SolanaInstruction, ProgramError> {
    let mut data = Vec::new();
    VerifyData::write(signature, message, &mut data)?;
    Ok(SolanaInstruction {
        program_id: *verifier,
        accounts: alloc::vec![AccountMeta::new_readonly(*authority, false)],
        data,
    })
}

#[cfg(test)]
mod tests {
    use {
        super::{SIGNATURE_LEN_PREFIX, VerifyData},
        alloc::vec::Vec,
        solana_program_error::ProgramError,
        test_case::test_case,
    };

    #[test]
    fn round_trips_and_reuses_buffer() {
        let mut data = Vec::new();
        VerifyData::write(&[7; 64], b"message", &mut data).unwrap();
        assert_eq!(&data[..SIGNATURE_LEN_PREFIX], &64u16.to_le_bytes());
        assert_eq!(
            VerifyData::parse(&data),
            Some(VerifyData {
                signature: &[7; 64],
                message: b"message",
            })
        );

        VerifyData::write(&[1, 2], b"", &mut data).unwrap();
        assert_eq!(data, [2, 0, 1, 2]);
        assert_eq!(
            VerifyData::parse(&data),
            Some(VerifyData {
                signature: &[1, 2],
                message: b"",
            })
        );
    }

    #[test_case(&[]; "empty")]
    #[test_case(&[1]; "truncated prefix")]
    #[test_case(&[3, 0, 1, 2]; "truncated signature")]
    fn parse_rejects_malformed_data(data: &[u8]) {
        assert_eq!(VerifyData::parse(data), None);
    }

    #[test]
    fn write_rejects_oversized_signature() {
        let signature = [0; u16::MAX as usize + 1];
        assert_eq!(
            VerifyData::write(&signature, &[], &mut Vec::new()),
            Err(ProgramError::InvalidArgument)
        );
    }
}
