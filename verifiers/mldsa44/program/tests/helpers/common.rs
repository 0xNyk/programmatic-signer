use {
    fips204::{
        ml_dsa_44,
        traits::{KeyGen, SerDes, Signer},
    },
    mollusk_svm::Mollusk,
    solana_account::Account,
    solana_address::Address,
    solana_rent::Rent,
    spl_programmatic_signer_mldsa44_verifier_interface::{
        ID, PUBLIC_KEY_LEN, SIGNATURE_LEN,
        pda::IdentityAccount,
        signing::CONTEXT,
        state::{IDENTITY_LEN, identity_data},
    },
};

pub const MESSAGE: &[u8] = b"serialized v1 message";

pub fn init_mollusk() -> Mollusk {
    Mollusk::new(&ID, "spl_programmatic_signer_mldsa44_verifier")
}

/// Rent-exempt balance of a complete identity account.
pub fn identity_rent() -> u64 {
    Rent::default().minimum_balance(IDENTITY_LEN)
}

/// An ML-DSA-44 key pair whose authority is its identity account.
pub struct Authority {
    private_key: ml_dsa_44::PrivateKey,
    pub public_key: [u8; PUBLIC_KEY_LEN],
}

impl Authority {
    pub fn new(seed: u8) -> Self {
        let (public_key, private_key) = ml_dsa_44::KG::keygen_from_seed(&[seed; 32]);
        Self {
            private_key,
            public_key: public_key.into_bytes(),
        }
    }

    pub fn address(&self) -> Address {
        IdentityAccount::derive_address(&ID, &self.public_key)
    }

    pub fn sign(&self, message: &[u8], context: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.private_key
            .try_sign_with_seed(&[9; 32], message, context)
            .unwrap()
    }

    pub fn sign_execution_message(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.sign(message, CONTEXT)
    }

    /// The complete identity account, as registration leaves it.
    pub fn identity(&self) -> Account {
        Account {
            lamports: identity_rent(),
            data: identity_data(&self.public_key),
            owner: ID,
            ..Account::default()
        }
    }
}
