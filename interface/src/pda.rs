#[cfg(feature = "codama")]
use codama_macros::CodamaPda;
use {crate::schemes::Scheme, solana_address::Address};

/// Programmatic signer PDA for an authority under a specific [`Scheme`].
///
/// Program-derived runtime signer. `Execute` authorizes it as a signer via
/// `invoke_signed` wherever payload instructions reference it, after the corresponding
/// authority has signed the execution message with `scheme`.
///
/// Seeds: `["programmatic-signer", scheme as u8, authority, bump]`
#[cfg_attr(
    feature = "codama",
    derive(CodamaPda),
    codama(seed(type = string(utf8), value = "programmatic-signer")),
    codama(seed(name = "scheme", type = link("scheme"))),
    codama(seed(name = "authority", type = public_key))
)]
pub struct ProgrammaticSigner;

impl ProgrammaticSigner {
    pub const SEED_PREFIX: &[u8] = b"programmatic-signer";

    #[inline(always)]
    pub fn derive_address_and_bump(
        program_id: &Address,
        scheme: Scheme,
        authority: &Address,
    ) -> (Address, u8) {
        Address::derive_program_address(
            &[Self::SEED_PREFIX, scheme.as_seed(), authority.as_ref()],
            program_id,
        )
        .expect("failed to derive ProgrammaticSigner from scheme and authority")
    }

    #[inline(always)]
    pub fn derive_address(program_id: &Address, scheme: Scheme, authority: &Address) -> Address {
        let (address, _bump) = Self::derive_address_and_bump(program_id, scheme, authority);
        address
    }

    /// Builds the CPI signer seeds for `invoke_signed`.
    #[inline]
    pub fn signer_seeds<'a>(scheme: Scheme, authority: &'a Address, bump: &'a u8) -> [&'a [u8]; 4] {
        [
            Self::SEED_PREFIX,
            scheme.as_seed(),
            authority.as_ref(),
            core::slice::from_ref(bump),
        ]
    }
}

#[cfg(test)]
mod tests {
    use {
        super::ProgrammaticSigner,
        crate::{id, schemes::Scheme},
        solana_address::Address,
    };

    #[test]
    fn derives_deterministic_off_curve_pda() {
        let program_id = Address::from([1; 32]);
        let authority = Address::from([2; 32]);

        let (pda, bump) =
            ProgrammaticSigner::derive_address_and_bump(&program_id, Scheme::Ed25519, &authority);
        assert_eq!(
            pda,
            ProgrammaticSigner::derive_address(&program_id, Scheme::Ed25519, &authority)
        );
        let seeds = ProgrammaticSigner::signer_seeds(Scheme::Ed25519, &authority, &bump);
        assert_eq!(
            Address::create_program_address(&seeds, &program_id).unwrap(),
            pda,
        );
        assert!(!pda.is_on_curve());
    }

    #[test]
    fn derives_frozen_ed25519_golden_vector() {
        let authority: Address = "AKnL4NNf3DGWZJS6cPknBuEGnVsV4A4m5tgebLHaRSZ9"
            .parse()
            .unwrap();
        let expected: Address = "qw3PixxBye56tJxAC189J4r1qPLqqQCbPS8JzyvGPd8"
            .parse()
            .unwrap();
        assert_eq!(
            ProgrammaticSigner::derive_address(&id(), Scheme::Ed25519, &authority),
            expected
        );
    }
}
