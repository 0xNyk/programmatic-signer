//! The contract between the SPL Programmatic Signer program and a signature verifier program.
//!
//! A verifier program checks offchain signatures for one signature scheme. `Execute` invokes its
//! `Verify` instruction once per authority signature, and the invocation either succeeds (the
//! signature is valid) or fails the transaction.
//!
//! ```text
//! Verify:  data:     0 (u8) || signature_len (u16 LE) || signature || message
//!          accounts: [authority (read-only, not a signer)]
//! ```
//!
//! - `message` is the serialized `v1::Message` the authority signed.
//! - `signature` is opaque to the programmatic signer program and encoded however the scheme
//!   needs. It may carry more than the signature itself, such as a mode byte or a public key.
//! - The authority's address is part of its programmatic signer's seeds, together with the
//!   program ID of the verifier. A verifier can therefore only authorize programmatic signers
//!   derived under its own program ID, and only for the authority it was given.
//!
//! A verifier must:
//!
//! - Succeed only if `signature` is the authority's signature over `message`. How it finds the
//!   authority's public key is its own business, but the key must be bound to the authority's
//!   address:
//!   - A key that fits in an address (such as Ed25519) can be the address itself.
//!   - A key read from an account at the authority's address requires checking that the verifier
//!     owns that account and that the identity it holds is complete.
//!   - A key carried in `signature` requires checking that the authority's address commits to it
//!     (for example, that the address is derived from the key's hash).
//! - Write nothing. The programmatic signer program ignores return data.
//! - Treat tags other than `0` as its own instructions (such as registering an identity), which
//!   `Execute` never invokes.
//!
//! The programmatic signer program never passes itself as a verifier and never grants the
//! authority signer privilege, even if it signed the outer transaction.
#![no_std]

extern crate alloc;

use {alloc::vec::Vec, core::fmt};

/// Instruction tag of `Verify`.
pub const VERIFY_TAG: u8 = 0;

/// Byte length of the `signature_len` prefix in `Verify` data.
pub const SIGNATURE_LEN_PREFIX: usize = core::mem::size_of::<u16>();

/// A parsed verifier instruction defined by this interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierInstruction<'a> {
    /// Checks `signature` by `accounts[0]` over `message`.
    Verify {
        /// Signature in the scheme-specific encoding the verifier expects.
        signature: &'a [u8],
        /// Serialized `v1::Message` the signature is over.
        message: &'a [u8],
    },
}

impl<'a> VerifierInstruction<'a> {
    /// Parses instruction data, returning `None` for malformed data or a tag this interface does
    /// not define (which a verifier may use for its own instructions).
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let (&tag, rest) = data.split_first()?;
        if tag != VERIFY_TAG {
            return None;
        }
        let (len, rest) = rest.split_first_chunk::<SIGNATURE_LEN_PREFIX>()?;
        let (signature, message) = rest.split_at_checked(usize::from(u16::from_le_bytes(*len)))?;
        Some(Self::Verify { signature, message })
    }
}

/// Error returned when a signature is longer than `u16::MAX` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureTooLong;

impl fmt::Display for SignatureTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("signature is longer than u16::MAX bytes")
    }
}

impl core::error::Error for SignatureTooLong {}

/// Writes `Verify` data for `signature` over `message` into `out`, replacing its contents.
///
/// Reuses `out`'s allocation, so a caller verifying several signatures does not allocate again
/// on a bump heap.
pub fn write_verify(
    signature: &[u8],
    message: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), SignatureTooLong> {
    let len = u16::try_from(signature.len()).map_err(|_| SignatureTooLong)?;
    out.clear();
    out.push(VERIFY_TAG);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(signature);
    out.extend_from_slice(message);
    Ok(())
}

#[cfg(test)]
mod tests {
    use {
        super::{SignatureTooLong, VERIFY_TAG, VerifierInstruction, write_verify},
        alloc::vec::Vec,
        test_case::test_case,
    };

    #[test]
    fn round_trips_and_reuses_buffer() {
        let mut data = Vec::new();
        write_verify(&[7; 64], b"message", &mut data).unwrap();
        assert_eq!(&data[..3], &[VERIFY_TAG, 64, 0]);
        assert_eq!(
            VerifierInstruction::parse(&data),
            Some(VerifierInstruction::Verify {
                signature: &[7; 64],
                message: b"message",
            })
        );

        let capacity = data.capacity();
        write_verify(&[1, 2], b"", &mut data).unwrap();
        assert_eq!(data, [VERIFY_TAG, 2, 0, 1, 2]);
        assert_eq!(data.capacity(), capacity);
        assert_eq!(
            VerifierInstruction::parse(&data),
            Some(VerifierInstruction::Verify {
                signature: &[1, 2],
                message: b"",
            })
        );
    }

    #[test_case(&[]; "empty")]
    #[test_case(&[VERIFY_TAG]; "missing length")]
    #[test_case(&[VERIFY_TAG, 1]; "truncated length")]
    #[test_case(&[VERIFY_TAG, 3, 0, 1, 2]; "truncated signature")]
    #[test_case(&[1, 0, 0]; "other tag")]
    #[test_case(&[u8::MAX, 0, 0]; "max tag")]
    fn parse_rejects_malformed_or_unknown_data(data: &[u8]) {
        assert_eq!(VerifierInstruction::parse(data), None);
    }

    #[test]
    fn write_rejects_oversized_signature() {
        let signature = [0; u16::MAX as usize + 1];
        assert_eq!(
            write_verify(&signature, &[], &mut Vec::new()),
            Err(SignatureTooLong)
        );
    }
}
