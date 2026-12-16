pub mod ed25519;

#[cfg(feature = "codama")]
use codama_macros::CodamaType;
use wincode::{SchemaRead, SchemaWrite};

/// Supported signature schemes used in PDA derivation.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "codama", derive(CodamaType))]
pub enum Scheme {
    /// Ed25519 signature verified against the authority's public key.
    Ed25519 = 0,
}

impl Scheme {
    /// Returns the PDA seed that gives each signature scheme a unique programmatic signer
    /// address.
    #[inline(always)]
    pub const fn as_seed(self) -> &'static [u8; 1] {
        match self {
            Self::Ed25519 => &[Self::Ed25519 as u8],
        }
    }
}

/// Borrowed offchain signature carried inside `Instruction::Execute`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
#[wincode(tag_encoding = "u8")]
#[cfg_attr(
    feature = "codama",
    derive(CodamaType),
    codama(enum_discriminator(size = number(u8)))
)]
pub enum SchemeSignature<'a> {
    /// 64-byte Ed25519 signature over the serialized `v1::Message`.
    #[wincode(tag = 0)]
    Ed25519(
        #[cfg_attr(feature = "codama", codama(type = fixed_size(bytes, 64)))]
        &'a ed25519::Signature,
    ),
}

impl SchemeSignature<'_> {
    /// Returns the [`Scheme`] associated with this signature.
    #[inline(always)]
    pub const fn scheme(&self) -> Scheme {
        match self {
            Self::Ed25519(_) => Scheme::Ed25519,
        }
    }
}
