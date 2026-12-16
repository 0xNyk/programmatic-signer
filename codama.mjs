import {
    argumentValueNode,
    arrayTypeNode,
    instructionAccountDisplayNode,
    instructionRemainingAccountsNode,
    publicKeyTypeNode,
    remainderCountNode,
    resolverValueNode,
} from 'codama';

// Adds `accountKeys` to `getExecuteInstruction` for the account resolver without serializing it into instruction data
const accountKeysArgument = {
    docs: ["One address for each key in the signed v1 message's account-key list, in message header order."],
    type: arrayTypeNode(publicKeyTypeNode(), remainderCountNode()),
};

// Wires up the JS account resolver in clients/js/src/hooked/resolvers.ts (not expressible in codama-macros)
const executeRemainingAccounts = instructionRemainingAccountsNode(
    resolverValueNode('resolveExecutionMessageAccounts', {
        dependsOn: [
            argumentValueNode('header'),
            argumentValueNode('instructions'),
            argumentValueNode('accountKeys'),
            argumentValueNode('relaySigners'),
        ],
        docs: 'Builds outer Execute accounts in signed v1 message order, dropping write locks on unused accounts and marking listed relay signers as transaction signers.',
    }),
    {
        display: instructionAccountDisplayNode({ label: 'Execution message accounts' }),
        docs: "One account for each key in the signed v1 message's static account-key list, in the same order.",
        isOptional: false,
        isSigner: 'either',
    },
);

export default {
    idl: 'target/codama-idl/interface.json',
    before: [
        {
            from: 'codama#updateInstructionsVisitor',
            args: [
                {
                    execute: {
                        arguments: {
                            accountKeys: accountKeysArgument,
                        },
                        remainingAccounts: [executeRemainingAccounts],
                    },
                },
            ],
        },
        { from: 'codama#setFixedAccountSizesVisitor' },
    ],
    scripts: {
        idl: { from: '@codama/renderers-core#writeIdlVisitor', args: ['idl.json'] },
        js: {
            from: '@codama/renderers-js',
            args: [
                'clients/js',
                {
                    kitImportStrategy: 'rootOnly',
                    syncPackageJson: true,
                    prettierOptions: {
                        arrowParens: 'avoid',
                        printWidth: 120,
                        singleQuote: true,
                        tabWidth: 4,
                        trailingComma: 'all',
                    },
                },
            ],
        },
    },
};
