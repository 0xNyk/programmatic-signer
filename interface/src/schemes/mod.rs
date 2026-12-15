use {
    pinocchio::{AccountView, ProgramResult},
    wincode::{SchemaRead, config::DefaultConfig},
};

/// Signature scheme used by `process_instruction` to verify authority message signatures.
pub trait SignatureScheme {
    /// Message signature type verified by [`verify`](Self::verify).
    type Signature: for<'de> SchemaRead<'de, DefaultConfig, Dst = Self::Signature>;

    /// Verifies `signature` for `authority` over the serialized `v1::Message` bytes.
    ///
    /// `authority` is the account in the required signer slot. A scheme whose public key fits in
    /// an address (such as Ed25519) verifies against `authority.address()` and ignores the
    /// account. A scheme whose public key does not fit (such as a post-quantum scheme) can instead
    /// read the key from an identity account the program owns. Validating that account (owner,
    /// layout, and that it was registered for this scheme) is the scheme's responsibility.
    fn verify(
        authority: &AccountView,
        signature: &Self::Signature,
        message_bytes: &[u8],
    ) -> ProgramResult;
}
