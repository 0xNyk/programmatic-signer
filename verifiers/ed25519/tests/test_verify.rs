use {
    mollusk_svm::{Mollusk, result::Check},
    solana_account::Account,
    solana_address::Address,
    solana_instruction::Instruction,
    solana_keypair::Keypair,
    solana_program_error::ProgramError,
    solana_signer::Signer as _,
    spl_programmatic_signer_interface::{
        error::Error,
        verifier::{ED25519_VERIFIER_ID, verify},
    },
    test_case::test_case,
};

const MESSAGE: &[u8] = b"serialized v1 message";

fn run(instruction: &Instruction, check: Check) {
    let mollusk = Mollusk::new(
        &ED25519_VERIFIER_ID,
        "spl_programmatic_signer_ed25519_verifier",
    );
    let accounts = instruction
        .accounts
        .iter()
        .map(|meta| (meta.pubkey, Account::default()))
        .collect::<Vec<_>>();
    mollusk.process_and_validate_instruction(instruction, &accounts, &[check]);
}

fn signed(authority: &Keypair, message: &[u8]) -> Instruction {
    let signature = authority.sign_message(message);
    verify(
        &ED25519_VERIFIER_ID,
        &authority.pubkey(),
        signature.as_ref(),
        MESSAGE,
    )
    .unwrap()
}

#[test]
fn accepts_valid_signature() {
    run(&signed(&Keypair::new(), MESSAGE), Check::success());
}

#[test]
fn rejects_signature_over_other_message() {
    run(
        &signed(&Keypair::new(), b"other message"),
        Check::err(Error::InvalidSignature.into()),
    );
}

#[test]
fn rejects_signature_by_other_key() {
    let mut instruction = signed(&Keypair::new(), MESSAGE);
    instruction.accounts[0].pubkey = Keypair::new().pubkey();
    run(&instruction, Check::err(Error::InvalidSignature.into()));
}

#[test]
fn rejects_forged_identity_key_signature() {
    // Non-strict Ed25519 verification accepts a forged signature for any message when the public
    // key is the identity point (`[1, 0, ...]`), the first 32 signature bytes are the base point,
    // and the last 32 bytes are `1`. This confirms we call `verify_strict`.
    let mut identity = [0u8; 32];
    identity[0] = 1;

    let mut forged = [0u8; 64];
    forged[..32].fill(102);
    forged[0] = 88;
    forged[32] = 1;

    let instruction = verify(
        &ED25519_VERIFIER_ID,
        &Address::from(identity),
        &forged,
        MESSAGE,
    )
    .unwrap();
    run(&instruction, Check::err(Error::InvalidSignature.into()));
}

#[test_case(63; "short signature")]
#[test_case(65; "long signature")]
#[test_case(0; "empty signature")]
fn rejects_wrong_signature_length(len: usize) {
    let instruction = verify(
        &ED25519_VERIFIER_ID,
        &Keypair::new().pubkey(),
        &vec![0; len],
        MESSAGE,
    )
    .unwrap();
    run(
        &instruction,
        Check::err(ProgramError::InvalidInstructionData),
    );
}

#[test]
fn rejects_truncated_data() {
    let mut instruction = signed(&Keypair::new(), MESSAGE);
    instruction.data.truncate(1);
    run(
        &instruction,
        Check::err(ProgramError::InvalidInstructionData),
    );
}

#[test]
fn rejects_missing_authority_account() {
    let mut instruction = signed(&Keypair::new(), MESSAGE);
    instruction.accounts.clear();
    run(&instruction, Check::err(ProgramError::NotEnoughAccountKeys));
}
