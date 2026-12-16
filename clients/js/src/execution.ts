import { assertIsSignatureBytes, type ReadonlyUint8Array } from '@solana/kit';

import { schemeSignature, type AuthoritySignatureArgs } from './generated';

/**
 * Builds an Ed25519 `AuthoritySignatureArgs` entry after verifying that `signature` is exactly
 * 64 bytes (preventing fixed-size byte encoding from silently padding or truncating invalid input).
 */
export function ed25519AuthoritySignature(accountIndex: number, signature: ReadonlyUint8Array): AuthoritySignatureArgs {
    assertIsSignatureBytes(signature);
    return {
        accountIndex,
        signature: schemeSignature('Ed25519', [signature]),
    };
}
