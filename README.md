### Since not every asset is tokenized... ;)

# evm-ownership-dvp-7573

Delivery-versus-payment based on [ERC-7573](https://eips.ethereum.org/EIPS/eip-7573) ("Conditional-upon-Transfer-Decryption
for DvP") where the **delivery leg is a smart contract ownership transfer** (OpenZeppelin `Ownable2Step`) instead of a token
transfer. The decryption contract requests the success key only if the ownership has actually been handed over.

The contracts are built for **two chains**: the ownership transfer runs on chain A (asset chain), the payment on
chain B (payment chain), and the contracts of the two chains never call each other. For simplicity both legs can
also run on the same chain.

> ERC-7573 is still a **Draft**. The interfaces are imported from the npm package
> [`@finmath.net/dvp`](https://www.npmjs.com/package/@finmath.net/dvp) (0.9.0, CC0-1.0) of the reference implementation
> [finmath-smart-financial-contracts](https://github.com/finmath/smart-financial-contracts), like the OpenZeppelin contracts.

## Contracts

The Solidity sources are in `src/main/resources/contracts`.

| Chain | Contract | Role |
|---|---|---|
| A (asset) | `OwnershipDecryptionContract` | `IDecryptionContractWithKeyGeneration` and `IKeyDecryptionOracleCallback`: has the oracle generate the keys, transfers the ownership of one `Ownable2Step` contract and requests the decryption of the success (execution) or failure (cancellation) key at the oracle |
| A (asset) | `OwnedAsset` | example `Ownable2Step` contract whose ownership is traded |
| A (asset) | `KeyDecryptionOracle` | `IKeyDecryptionOracle`: on-chain proxy of the off-chain decryption oracle, copied unchanged from the [finmath reference implementation](https://github.com/finmath/finmath-smart-derivative-contract/blob/0bdc85e59814ec71976fe636911673742491942f/solidity/framework/contracts/dvp/erc7573/KeyDecryptionOracle.sol) (CC0-1.0) |
| B (payment) | `TokenLockingContract` | `ILockingContract`: locks ERC-20 tokens under the `keccak256` hashes of the two keys and releases them to whoever presents a key |
| B (payment) | `PaymentToken` | example ERC-20 for the payment leg |

## Flow

Alice owns `OwnedAsset` on chain A and sells the ownership to Bob for 100 PAY on chain B.

![Sequence diagram: key generation, payment leg on chain B, delivery leg and key release on chain A, settlement on chain B](docs/images/ownership-dvp-flow.png)

Source: [`docs/diagrams/ownership-dvp-flow.puml`](docs/diagrams/ownership-dvp-flow.puml) (PlantUML; render with
`java -jar plantuml.jar -tpng -o ../images docs/diagrams/ownership-dvp-flow.puml`).

Keys: only the decryption oracle generates keys, on request of the decryption contract on chain A. Each key `K` is a
key document that names the decryption contract and the transaction
(`<releaseKey contract="eip155:…" transaction="…">random</releaseKey>`, format of the ERC-7573 rationale and the
finmath oracle). The oracle publishes `enc(K)` (RSA-OAEP with its public key) and `hash(K)` (keccak256) and decrypts a
key only for the contract and transaction named in it. Alice and Bob never see a key before it is released; they only
carry `enc(K)` and `hash(K)` from chain A to chain B.

| # | Chain | Call | Caller |
|---|---|---|---|
| 1 | A | `OwnershipDecryptionContract.inceptTransfer(id, 1, from=Alice, to=Bob, tx, callback=0)`: calls `KeyDecryptionOracle.requestGenerateEncryptedHashedKeys(id, callback, receiver, tx, [KEY_EXECUTION, KEY_CANCELLATION])` | Bob |
| 2 | A | `KeyDecryptionOracle.fulfillEncryptedHashedKeysGeneration(requestId, keys, …)`: the proxy calls back `onEncryptedHashedKeysGenerated`, the decryption contract stores `enc(K)` and `hash(K)` (`getInceptionKeyMaterial`) | off-chain decryption oracle |
| 3 | B | `TokenLockingContract.inceptTransfer(id, 100, from=Bob, to=Alice, tx, hash(K_cancel), enc(K_cancel))` | Alice |
| 4 | B | after checking `hash(K_cancel)` against chain A: `PaymentToken.approve` + `confirmTransfer(…, hash(K_exec), enc(K_exec))`: tokens are locked | Bob |
| 5 | A | after checking the lock and both hashes against chain A: `confirmTransfer(id, 1, Alice, Bob, tx, 0, enc(K_exec), enc(K_cancel))` | Alice |
| 6 | A | `OwnedAsset.transferOwnership(decryptionContract)`: nomination only, Alice can still revoke it | Alice |
| 7 | A | `transferAndDecrypt(id)`: accepts the ownership, nominates Bob, emits `TransferKeyRequested(enc(K_exec))` and calls `KeyDecryptionOracle.requestDecrypt(id, enc(K_exec), callback, tx)` | Alice |
| 8 | A | `KeyDecryptionOracle.fulfillDecryption(requestId, K_exec)`: the proxy calls back `onKeyReleased`, the decryption contract checks `keccak256(K_exec)` and emits `TransferKeyReleased(success = true)` | off-chain decryption oracle |
| 9 | B | `TokenLockingContract.transferWithKey(id, K_exec)`: tokens to Alice | anyone (e.g. Alice or a relayer) |
| 10 | A | `OwnedAsset.acceptOwnership()` | Bob |

If Alice has not nominated the decryption contract in step 7, or a participant calls `cancelAndDecrypt` before step 7,
the cancellation key is released instead. Presenting it in step 9 returns the tokens to Bob.

Design decisions:

- no calls between the chains: the decryption contract accepts no inception callback (`callback` must be 0), the
  released key is presented on chain B by a participant or a relayer,
- keys come from the oracle only: the decryption contract rejects the inception with keys of the parties and
  `releaseKey`; only the oracle proxy given in the constructor may call back,
- the locking contract cannot check the key hashes against chain A, so each participant enters only the key that
  benefits the counterparty: `to` (Alice) incepts with the cancellation key, `from` (Bob) locks with the execution key.
  Each checks the other one against `getInceptionKeyMaterial` on chain A before locking or delivering,
- one decryption contract per asset contract (constructor), `amount` must be `1`,
- `transaction` is application data (e.g. a trade reference); the oracle binds the keys to it,
- confirmations on chain A must come from the counterparty of the inception,
- only the current owner (`from`) can call `transferAndDecrypt`, so the receiver cannot cause a failure prematurely,
- after step 7 the decryption contract stays owner with Bob as pending owner. It has no further access to the asset,
  so only Bob can complete the transfer,
- after a denial of the oracle a participant can request the key again (`retryKeyRequest`). The proxy must allowlist
  the decryption contract as requester and charge no fee.

## Build and test

Requirements: Node.js, JDK 21, Maven; for Anvil additionally [Foundry](https://getfoundry.sh).

```bash
npm install
npm test                      # Hardhat tests (test/OwnershipDvp.test.js)

mvn compile                   # npm install, Hardhat compile, web3j wrappers from the Hardhat artifacts
mvn exec:java                 # Java demo on one Hardhat chain (default)
mvn exec:java -Ddemo.paymentRpc=http://127.0.0.1:8546                       # two Hardhat chains
mvn exec:java -Ddemo.network=anvil                                          # one Anvil chain
mvn exec:java -Ddemo.network=anvil -Ddemo.paymentRpc=http://127.0.0.1:8546  # two Anvil chains
```

The Hardhat tests deploy the contracts of both chains on one Hardhat network; the contracts never call each other.

The contracts are compiled once by Hardhat for EVM `paris` (no `PUSH0`, `MCOPY`, …), so the bytecode also runs on
chains with older forks, e.g. a Besu network on London. Maven generates the web3j wrappers from these artifacts and
compiles no Solidity itself.

### Java demo

The Java demo (`src/main/java/.../OwnershipDvpDemo.java`) deploys all contracts, plays the off-chain decryption oracle
(RSA key pair; it generates the key documents, encrypts them with RSA-OAEP and fulfills the generation and decryption
requests at the `KeyDecryptionOracle` proxy) and runs the flow above. Settings are system properties (`-D…`):

| Setting | Default | Meaning |
|---|---|---|
| `demo.network` | `hardhat` | node of chain A: `hardhat`, `anvil`, `besu` or `external` (any node, e.g. a public chain) |
| `demo.paymentNetwork` | `demo.network` | node of chain B |
| `demo.assetRpc` | `http://127.0.0.1:8545` | RPC endpoint of chain A (asset chain) |
| `demo.paymentRpc` | `demo.assetRpc` | RPC endpoint of chain B (payment chain); the same endpoint runs both legs on one chain |
| `demo.deployerKey`, `demo.aliceKey`, `demo.bobKey`, `demo.oracleKey` | Hardhat/Anvil accounts #0 - #3 | hex private key or key file: a file with a hex private key (e.g. a Besu `key` file) or a JSON keystore |
| `demo.keyPassword` | empty | password of the JSON keystores |
| `demo.fundingKey` | none | optional account (same format) that tops up the demo accounts on each chain |
| `demo.fundingEther` | `1` | balance the funding account tops up to |
| `demo.gas` | `auto` | `auto`: dynamic EIP-1559 fees on Ethereum Mainnet (1), Sepolia (11155111), Polygon PoS (137) and Polygon Amoy (80002), otherwise twice the gas price of the node; `dynamic` or `static` force one of them |

- Hardhat and Anvil are started by the demo if no node answers (chain id 31337 for chain A and 31338 for chain B, log
  in `target/<network>-<port>-node.log`) and stopped at the end.
- Besu and external nodes must already be running. A running node must match its network setting (checked with
  `web3_clientVersion`, e.g. `besu/v26.7.1/linux-x86_64/openjdk-java-25`; `external` accepts any client).
- Two different chains must have different chain ids.
- Without `demo.fundingKey` an account without ether stops the demo before the first transaction (unless the chain
  charges no gas). Alice and Bob need different accounts.

Examples:

```bash
# running Besu network, demo accounts funded by a Besu dev account (key file)
mvn exec:java -Ddemo.network=besu -Ddemo.assetRpc=http://besu-host:8545 -Ddemo.fundingKey=/path/to/key

# asset chain on Besu, payment chain on Sepolia, own accounts
mvn exec:java -Ddemo.network=besu -Ddemo.assetRpc=http://besu-host:8545 \
  -Ddemo.paymentNetwork=external -Ddemo.paymentRpc=https://ethereum-sepolia-rpc.publicnode.com \
  -Ddemo.deployerKey=keys/deployer.json -Ddemo.aliceKey=keys/alice.json -Ddemo.bobKey=keys/bob.json \
  -Ddemo.oracleKey=keys/oracle.json -Ddemo.keyPassword=…
```

## License

Apache-2.0. Imported packages and copied files keep their license: ERC-7573 interfaces (`@finmath.net/dvp`) and
`KeyDecryptionOracle` CC0-1.0, OpenZeppelin MIT.
The SPDX header of each Solidity file is authoritative.
