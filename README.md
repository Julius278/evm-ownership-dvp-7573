### Since not every asset is tokenized... ;)

# evm-ownership-dvp-7573

Delivery-versus-payment based on [ERC-7573](https://eips.ethereum.org/EIPS/eip-7573) ("Conditional-upon-Transfer-Decryption
for DvP") where the **delivery leg is a smart contract ownership transfer** (OpenZeppelin `Ownable2Step`) instead of a token
transfer. The decryption contract requests the success key only if the ownership has actually been handed over.

> ERC-7573 is still a **Draft**. The interfaces are imported from the npm package
> [`@finmath.net/dvp`](https://www.npmjs.com/package/@finmath.net/dvp) (0.9.0, CC0-1.0) of the reference implementation
> [finmath-smart-financial-contracts](https://github.com/finmath/smart-financial-contracts), like the OpenZeppelin contracts.

## Contracts

The Solidity sources are in `src/main/resources/contracts`.

| Contract | Role |
|---|---|
| `OwnershipDecryptionContract` | `IDecryptionContract`: transfers the ownership of one `Ownable2Step` contract and requests the success (execution) or failure (cancellation) key |
| `TokenLockingContract` | `ILockingContract`: locks ERC-20 tokens under `keccak256` hashes of both keys and releases them to whoever presents a key |
| `OwnedAsset` | example `Ownable2Step` contract whose ownership is traded |
| `PaymentToken` | example ERC-20 for the payment leg |

## Flow

Alice owns `OwnedAsset` and sells the ownership to Bob for 100 PAY.

| # | Leg | Call | Caller |
|---|---|---|---|
| 1 | payment | `TokenLockingContract.inceptTransfer(id, 100, from=Bob, to=Alice, tx, hash(K_cancel), enc(K_cancel))` | Alice |
| 2 | payment | `PaymentToken.approve` + `confirmTransfer(..., hash(K_exec), enc(K_exec))`: tokens are locked | Bob |
| 3 | delivery | `OwnershipDecryptionContract.inceptTransfer(id, 1, from=Alice, to=Bob, tx, enc(K_exec), enc(K_cancel))` | Bob |
| 4 | delivery | `confirmTransfer(...)` with identical arguments and `callback = address(0)` | Alice |
| 5 | delivery | `OwnedAsset.transferOwnership(decryptionContract)`: nomination only, Alice can still revoke it | Alice |
| 6 | delivery | `transferAndDecrypt(id)`: accepts the ownership, nominates Bob, emits `TransferKeyRequested(enc(K_exec))` | Alice |
| 7 | oracle | `releaseKey(id, K_exec)`: emits `TransferKeyReleased(success = true)` | decryption oracle |
| 8 | payment | `TokenLockingContract.transferWithKey(id, K_exec)`: tokens to Alice | anyone |
| 9 | delivery | `OwnedAsset.acceptOwnership()` | Bob |

If Alice has not nominated the decryption contract in step 6, or a participant calls `cancelAndDecrypt` before step 6,
the cancellation key is requested instead. Presenting it in step 8 returns the tokens to Bob.

Design decisions:

- one decryption contract per asset contract (constructor), `amount` must be `1`,
- `transaction` is free application data (e.g. a trade reference). It is only stored and compared,
- confirmations must come from the counterparty of the inception,
- only the current owner (`from`) can call `transferAndDecrypt`, so the receiver cannot cause a failure prematurely,
- after step 6 the decryption contract stays owner with Bob as pending owner. It has no further access to the asset,
  so only Bob can complete the transfer,
- only synchronous inceptions: the key generation extension (`IDecryptionContractWithKeyGeneration`) and the oracle
  proxy (`IKeyDecryptionOracle`) are not implemented. The decryption oracle is a single trusted address.

## Build and test

Requirements: Node.js, JDK 21, Maven; for Anvil additionally [Foundry](https://getfoundry.sh).

```bash
npm install
npm test                      # Hardhat tests (test/OwnershipDvp.test.js)

mvn compile                   # npm install, compile contracts, generate web3j wrappers
mvn exec:java                 # Java demo on Hardhat (default)
mvn exec:java -Ddemo.network=anvil
```

The Java demo (`src/main/java/.../OwnershipDvpDemo.java`) deploys all contracts with the development accounts,
plays the decryption oracle (RSA key pair, keys encrypted with its public key using RSA-OAEP) and runs the flow above.

| Setting | Default | Meaning |
|---|---|---|
| `demo.network` | `hardhat` | local chain: `hardhat` or `anvil` |
| `demo.rpc` | `http://127.0.0.1:8545` | RPC endpoint of the node |

If no node answers at `demo.rpc`, the demo starts the selected one (`npx hardhat node` or `anvil`, log in
`target/<network>-node.log`) and stops it at the end. A node that is already running (e.g. `npm run node` or `anvil`)
is used if it matches `demo.network`, otherwise the demo stops with an error. Hardhat and Anvil use the same
development accounts and chain id 31337.

## License

Apache-2.0. Imported packages keep their license: ERC-7573 interfaces (`@finmath.net/dvp`) CC0-1.0, OpenZeppelin MIT.
The SPDX header of each Solidity file is authoritative.
