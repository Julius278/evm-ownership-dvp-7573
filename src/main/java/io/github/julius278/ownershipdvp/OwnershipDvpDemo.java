package io.github.julius278.ownershipdvp;

import io.github.julius278.ownershipdvp.contracts.KeyDecryptionOracle;
import io.github.julius278.ownershipdvp.contracts.OwnedAsset;
import io.github.julius278.ownershipdvp.contracts.OwnershipDecryptionContract;
import io.github.julius278.ownershipdvp.contracts.PaymentToken;
import io.github.julius278.ownershipdvp.contracts.TokenLockingContract;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.Hash;
import org.web3j.crypto.WalletUtils;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.DefaultBlockParameterName;
import org.web3j.protocol.core.methods.request.Transaction;
import org.web3j.protocol.core.methods.response.TransactionReceipt;
import org.web3j.protocol.http.HttpService;
import org.web3j.tx.RawTransactionManager;
import org.web3j.tx.TransactionManager;
import org.web3j.tx.Transfer;
import org.web3j.tx.gas.ContractGasProvider;
import org.web3j.tx.gas.DynamicEIP1559GasProvider;
import org.web3j.tx.gas.StaticGasProvider;
import org.web3j.tx.response.PollingTransactionReceiptProcessor;
import org.web3j.utils.Convert;
import org.web3j.utils.Numeric;

import org.w3c.dom.Element;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Runs one ERC-7573 delivery-versus-payment on one chain or across two chains: Alice sells the ownership of an
 * {@link OwnedAsset} (Ownable2Step) on the asset chain to Bob for 100 PAY tokens on the payment chain. The contracts
 * are built for two chains and never call each other; the participants carry the key hashes and the released key
 * across. For simplicity both chains can be the same chain.
 *
 * <ul>
 *     <li>asset chain: {@link OwnershipDecryptionContract} has the oracle proxy {@link KeyDecryptionOracle} generate an
 *     execution and a cancellation key (the parties never see a key before it is released), transfers the ownership
 *     and requests the decryption of the execution key on success (otherwise of the cancellation key),</li>
 *     <li>payment chain: {@link TokenLockingContract} locks Bob's tokens under the hashes of the generated keys; each
 *     participant enters the hash that benefits the counterparty and checks the other one against the asset chain,</li>
 *     <li>off-chain decryption oracle: played by this demo. It holds an RSA key pair, generates each key as key document
 *     (contract, transaction, random data; XML format of the ERC-7573 rationale and the finmath oracle), encrypts it
 *     with its public key (RSA-OAEP) and hashes it with keccak256. It decrypts only for the contract and transaction
 *     named in the key document.</li>
 * </ul>
 *
 * Usage: {@code mvn compile exec:java [-Ddemo.<setting>=<value> ...]}, settings (system properties):
 * <ul>
 *     <li>{@code demo.network}: node of the asset chain, {@code hardhat} (default), {@code anvil}, {@code besu} or
 *     {@code external} (any node, e.g. a public chain); {@code demo.paymentNetwork}: node of the payment chain
 *     (default: {@code demo.network}),</li>
 *     <li>{@code demo.assetRpc} (default {@code http://127.0.0.1:8545}), {@code demo.paymentRpc} (default: the asset
 *     chain); a different endpoint runs the payment leg on a second chain with a different chain id,</li>
 *     <li>{@code demo.deployerKey}, {@code demo.aliceKey}, {@code demo.bobKey}, {@code demo.oracleKey}: hex private key
 *     or key file (hex private key, e.g. a Besu key file, or JSON keystore with {@code demo.keyPassword}); default:
 *     Hardhat/Anvil development accounts #0 - #3,</li>
 *     <li>{@code demo.fundingKey} (optional, same format) and {@code demo.fundingEther} (default 1): an account that
 *     tops up the demo accounts to this balance on each chain,</li>
 *     <li>{@code demo.gas}: {@code auto} (default; dynamic EIP-1559 fees on known public chains, otherwise the gas
 *     price of the node), {@code dynamic} or {@code static}.</li>
 * </ul>
 * Hardhat and Anvil are started by the demo if no node answers (chain id 31337 for the asset chain, 31338 for the
 * payment chain; log in {@code target/<network>-<port>-node.log}) and stopped at the end. Besu and external nodes must
 * be running. A running node must match its network setting ({@code external}: any client).
 */
public class OwnershipDvpDemo {

    // development accounts #0 - #3 of Hardhat and Anvil (same default mnemonic; public test keys, never use them on a
    // real network)
    private static final String DEPLOYER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    private static final String ALICE_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
    private static final String BOB_KEY = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
    private static final String ORACLE_KEY = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6";
    private static final Pattern HEX_KEY = Pattern.compile("(0x)?[0-9a-fA-F]{64}");

    // chain ids of nodes started by the demo
    private static final long ASSET_CHAIN_ID = 31337;
    private static final long PAYMENT_CHAIN_ID = 31338;

    // public chains with real fees: dynamic EIP-1559 gas provider (demo.gas=auto)
    private static final Map<Long, String> PUBLIC_CHAINS = Map.of(
            1L, "Ethereum Mainnet",
            11155111L, "Ethereum Sepolia",
            137L, "Polygon PoS",
            80002L, "Polygon Amoy");
    private static final BigInteger GAS_LIMIT = BigInteger.valueOf(6_000_000);
    private static final long RECEIPT_TIMEOUT_MILLIS = 600_000;

    private static final BigInteger PRICE = Convert.toWei("100", Convert.Unit.ETHER).toBigInteger();
    private static final BigInteger ONE_OWNERSHIP = BigInteger.ONE;
    private static final BigInteger LOCKED = BigInteger.TWO; // TokenLockingContract.State
    private static final BigInteger STRICT_REVERT = BigInteger.ZERO; // KeyDecryptionOracle.FulfillmentMode
    private static final String NO_CALLBACK = "0x0000000000000000000000000000000000000000";

    // RSA-OAEP with SHA-256 for digest and MGF1 (set explicitly, the JDK default for MGF1 would be SHA-1);
    // 3072 bits encrypt up to 318 bytes, enough for the key document of a short transaction
    private static final int RSA_KEY_SIZE = 3072;
    private static final String RSA_CIPHER = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final OAEPParameterSpec OAEP_SHA256 =
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    private static final String KEY_NAMESPACE = "http://finnmath.net/erc/ILockingContract";

    public static void main(String[] args) throws Exception {
        String network = setting("demo.network", "hardhat");
        String paymentNetwork = setting("demo.paymentNetwork", network);
        String assetRpc = setting("demo.assetRpc", "http://127.0.0.1:8545");
        String paymentRpc = setting("demo.paymentRpc", assetRpc);

        Credentials deployer = credentials("demo.deployerKey", DEPLOYER_KEY);
        Credentials alice = credentials("demo.aliceKey", ALICE_KEY);
        Credentials bob = credentials("demo.bobKey", BOB_KEY);
        Credentials oracle = credentials("demo.oracleKey", ORACLE_KEY);
        if (alice.getAddress().equalsIgnoreCase(bob.getAddress())) {
            throw new IllegalArgumentException("alice and bob need different accounts");
        }
        Credentials funder = credentials("demo.fundingKey", null);

        List<Process> nodes = new ArrayList<>();
        List<Web3j> clients = new ArrayList<>();
        try {
            Web3j assetChain = connect("asset chain", network, assetRpc, ASSET_CHAIN_ID, nodes);
            clients.add(assetChain);
            Web3j paymentChain = assetChain;
            if (!paymentRpc.equals(assetRpc)) {
                paymentChain = connect("payment chain", paymentNetwork, paymentRpc, PAYMENT_CHAIN_ID, nodes);
                clients.add(paymentChain);
            }
            long assetChainId = chainId(assetChain);
            long paymentChainId = chainId(paymentChain);
            if (paymentChain != assetChain && assetChainId == paymentChainId) {
                throw new IllegalStateException("asset chain and payment chain have the same chain id " + assetChainId);
            }
            log(paymentChain == assetChain ? "payment chain = asset chain" : "payment leg on a second chain");

            // local nodes mine at once; other chains are polled every second
            long pollingMillis = isLocal(network) && isLocal(paymentNetwork) ? 100 : 1_000;
            ContractGasProvider assetGas = gasProvider(assetChain, assetChainId);
            ContractGasProvider paymentGas = paymentChain == assetChain ? assetGas : gasProvider(paymentChain, paymentChainId);
            ensureFunds("asset chain", assetChain, assetChainId, assetGas, pollingMillis, funder, deployer, alice, bob, oracle);
            if (paymentChain != assetChain) {
                ensureFunds("payment chain", paymentChain, paymentChainId, paymentGas, pollingMillis, funder, deployer, alice, bob);
            }

            run(assetChain, assetChainId, assetGas, paymentChain, paymentChainId, paymentGas, pollingMillis,
                    deployer, alice, bob, oracle);
        } finally {
            clients.forEach(Web3j::shutdown);
            for (Process node : nodes) {
                node.descendants().forEach(ProcessHandle::destroy);
                node.destroy();
            }
        }
    }

    static void run(Web3j assetChain, long assetChainId, ContractGasProvider assetGas,
            Web3j paymentChain, long paymentChainId, ContractGasProvider paymentGas, long pollingMillis,
            Credentials deployer, Credentials alice, Credentials bob, Credentials oracle) throws Exception {
        log("alice (owner, receives payment) %s", alice.getAddress());
        log("bob   (payer, receives ownership) %s", bob.getAddress());

        // --- deployment: asset chain ------------------------------------------------------------------------------
        TransactionManager assetDeployer = transactionManager(assetChain, assetChainId, deployer, pollingMillis);
        OwnedAsset asset = OwnedAsset.deploy(assetChain, assetDeployer, assetGas, alice.getAddress(), "Example asset").send();
        // oracle proxy: StrictRevert (a failing callback reverts the fulfillment), only allowlisted requesters
        KeyDecryptionOracle keyOracle = KeyDecryptionOracle.deploy(assetChain, assetDeployer, assetGas, oracle.getAddress(),
                STRICT_REVERT, false).send();
        OwnershipDecryptionContract decryption = OwnershipDecryptionContract.deploy(
                assetChain, assetDeployer, assetGas, asset.getContractAddress(), keyOracle.getContractAddress()).send();
        keyOracle.setRequester(decryption.getContractAddress(), true).send();
        log("asset chain %d: asset %s, decryption %s, oracle proxy %s", assetChainId, asset.getContractAddress(),
                decryption.getContractAddress(), keyOracle.getContractAddress());

        // --- deployment: payment chain ----------------------------------------------------------------------------
        TransactionManager paymentDeployer = transactionManager(paymentChain, paymentChainId, deployer, pollingMillis);
        PaymentToken token = PaymentToken.deploy(paymentChain, paymentDeployer, paymentGas, deployer.getAddress()).send();
        token.mint(bob.getAddress(), PRICE).send();
        TokenLockingContract locking = TokenLockingContract.deploy(paymentChain, paymentDeployer, paymentGas, token.getContractAddress()).send();
        log("payment chain %d: token %s, locking %s", paymentChainId, token.getContractAddress(), locking.getContractAddress());

        // --- off-chain decryption oracle: RSA key pair, only the oracle can decrypt ---------------------------------
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(RSA_KEY_SIZE);
        KeyPair oracleKeyPair = rsa.generateKeyPair();
        KeyDecryptionOracle keyOracleAsOracle = KeyDecryptionOracle.load(keyOracle.getContractAddress(), assetChain,
                transactionManager(assetChain, assetChainId, oracle, pollingMillis), assetGas);

        BigInteger id = BigInteger.ONE;
        byte[] transaction = "trade-0001".getBytes(StandardCharsets.UTF_8);

        // --- asset chain: bob incepts the delivery, the decryption contract requests the keys at the oracle -------
        OwnershipDecryptionContract decryptionAlice = OwnershipDecryptionContract.load(decryption.getContractAddress(), assetChain,
                transactionManager(assetChain, assetChainId, alice, pollingMillis), assetGas);
        OwnershipDecryptionContract decryptionBob = OwnershipDecryptionContract.load(decryption.getContractAddress(), assetChain,
                transactionManager(assetChain, assetChainId, bob, pollingMillis), assetGas);
        TransactionReceipt incepted = decryptionBob.inceptTransfer(id, ONE_OWNERSHIP, alice.getAddress(), bob.getAddress(),
                transaction, NO_CALLBACK).send();

        // --- off-chain oracle: generates the keys; the proxy calls back the decryption contract ---------------------
        KeyDecryptionOracle.EncryptedHashedKeysGenerationRequestedEventResponse generation =
                KeyDecryptionOracle.getEncryptedHashedKeysGenerationRequestedEvents(incepted).getFirst();
        List<KeyDecryptionOracle.EncryptedHashedKey> keys = new ArrayList<>();
        for (byte[] keyId : generation.keyIds) {
            byte[] key = keyDocument(assetChainId, generation.receiverContract, generation.transaction);
            keys.add(new KeyDecryptionOracle.EncryptedHashedKey(keyId, encrypt(oracleKeyPair.getPublic(), key), Hash.sha3(key)));
        }
        keyOracleAsOracle.fulfillEncryptedHashedKeysGeneration(generation.requestId, keys,
                generation.receiverContract, generation.transaction).send();
        // available, enc(K_exec), hash(K_exec), enc(K_cancel), hash(K_cancel)
        var keyMaterial = decryption.getInceptionKeyMaterial(id).send();
        log("keys generated by the oracle (request %s)", generation.requestId);

        // --- payment chain: alice incepts with the cancellation key, bob checks it against the asset chain and locks
        // with the execution key; each enters only the key that benefits the counterparty
        TokenLockingContract lockingAlice = TokenLockingContract.load(locking.getContractAddress(), paymentChain,
                transactionManager(paymentChain, paymentChainId, alice, pollingMillis), paymentGas);
        TokenLockingContract lockingBob = TokenLockingContract.load(locking.getContractAddress(), paymentChain,
                transactionManager(paymentChain, paymentChainId, bob, pollingMillis), paymentGas);
        lockingAlice.inceptTransfer(id, PRICE, bob.getAddress(), alice.getAddress(), transaction,
                keyMaterial.component5(), keyMaterial.component4()).send();
        if (!Arrays.equals(locking.getTransfer(id).send().component5(), keyMaterial.component5())) {
            throw new IllegalStateException("cancellation key of the payment differs from the asset chain");
        }
        PaymentToken.load(token.getContractAddress(), paymentChain, transactionManager(paymentChain, paymentChainId, bob, pollingMillis), paymentGas)
                .approve(locking.getContractAddress(), PRICE).send();
        lockingBob.confirmTransfer(id, PRICE, bob.getAddress(), alice.getAddress(), transaction,
                keyMaterial.component3(), keyMaterial.component2()).send();
        log("payment locked: %s PAY", Convert.fromWei(token.balanceOf(locking.getContractAddress()).send().toString(), Convert.Unit.ETHER));

        // --- alice checks the locked payment against the asset chain, confirms and delivers ----------------------
        var payment = locking.getTransfer(id).send();
        if (!payment.component1().equals(LOCKED) || !payment.component4().equals(PRICE)
                || !Arrays.equals(payment.component6(), keyMaterial.component3())
                || !Arrays.equals(payment.component5(), keyMaterial.component5())) {
            throw new IllegalStateException("payment not locked under the keys of the asset chain");
        }
        decryptionAlice.confirmTransfer(id, ONE_OWNERSHIP, alice.getAddress(), bob.getAddress(), transaction,
                NO_CALLBACK, keyMaterial.component2(), keyMaterial.component4()).send();

        OwnedAsset assetAlice = OwnedAsset.load(asset.getContractAddress(), assetChain,
                transactionManager(assetChain, assetChainId, alice, pollingMillis), assetGas);
        assetAlice.transferOwnership(decryption.getContractAddress()).send();
        TransactionReceipt finalized = decryptionAlice.transferAndDecrypt(id).send();
        log("ownership handed over: owner %s, pending owner %s", asset.owner().send(), asset.pendingOwner().send());

        // --- off-chain oracle: decrypts the requested key if the key document names the requesting contract and the
        // transaction; the proxy calls back onKeyReleased, the key is published on the asset chain
        KeyDecryptionOracle.DecryptionRequestedEventResponse request =
                KeyDecryptionOracle.getDecryptionRequestedEvents(finalized).getFirst();
        byte[] key = decrypt(oracleKeyPair.getPrivate(), request.encryptedKey);
        byte[] releasedKey = isEligible(key, assetChainId, request.callback, request.transaction) ? key : new byte[0];
        TransactionReceipt released = keyOracleAsOracle.fulfillDecryption(request.requestId, releasedKey).send();
        OwnershipDecryptionContract.TransferKeyReleasedEventResponse release =
                OwnershipDecryptionContract.getTransferKeyReleasedEvents(released).getFirst();
        log("decryption request %s fulfilled, key released on the asset chain, success=%s", request.requestId, release.success);

        // --- settlement: alice presents the released key on the payment chain, bob accepts the ownership ----------
        lockingAlice.transferWithKey(id, release.key).send();
        OwnedAsset.load(asset.getContractAddress(), assetChain, transactionManager(assetChain, assetChainId, bob, pollingMillis), assetGas)
                .acceptOwnership().send();

        BigInteger aliceBalance = token.balanceOf(alice.getAddress()).send();
        String newOwner = asset.owner().send();
        log("alice balance %s PAY (payment chain), asset owner %s (asset chain)",
                Convert.fromWei(aliceBalance.toString(), Convert.Unit.ETHER), newOwner);
        if (!release.success || !Arrays.equals(Hash.sha3(release.key), keyMaterial.component3())
                || !aliceBalance.equals(PRICE) || !newOwner.equalsIgnoreCase(bob.getAddress())) {
            throw new IllegalStateException("DvP did not settle as expected");
        }
        log("DvP settled: ownership to bob, payment to alice");
    }

    /* ------------------------------------ settings and accounts ------------------------------------ */

    private static String setting(String name, String defaultValue) {
        String value = System.getProperty(name);
        return value == null || value.isBlank() ? defaultValue : value.trim();
    }

    /**
     * Account of a setting: hex private key, or a key file with a hex private key (e.g. a Besu key file) or a JSON
     * keystore (password: {@code demo.keyPassword}). Returns null if neither the setting nor a default is given.
     */
    private static Credentials credentials(String name, String defaultKey) throws Exception {
        String value = setting(name, defaultKey);
        if (value == null) {
            return null;
        }
        if (HEX_KEY.matcher(value).matches()) {
            return Credentials.create(value);
        }
        Path file = Path.of(value);
        if (!Files.isRegularFile(file)) {
            throw new IllegalArgumentException(name + ": neither a private key nor a key file: " + value);
        }
        String content = Files.readString(file).trim();
        if (HEX_KEY.matcher(content).matches()) {
            return Credentials.create(content);
        }
        return WalletUtils.loadCredentials(setting("demo.keyPassword", ""), file.toFile());
    }

    /**
     * Checks that the accounts can pay for their transactions. With {@code demo.fundingKey} the funding account tops
     * up every account below {@code demo.fundingEther}; without it an account without ether stops the demo early,
     * unless the chain charges no gas.
     */
    private static void ensureFunds(String name, Web3j web3j, long chainId, ContractGasProvider gas, long pollingMillis,
            Credentials funder, Credentials... accounts) throws Exception {
        BigInteger minimum = Convert.toWei(setting("demo.fundingEther", "1"), Convert.Unit.ETHER).toBigInteger();
        Map<String, Credentials> distinct = new LinkedHashMap<>();
        for (Credentials account : accounts) {
            distinct.putIfAbsent(account.getAddress(), account);
        }
        for (String address : distinct.keySet()) {
            BigInteger balance = web3j.ethGetBalance(address, DefaultBlockParameterName.LATEST).send().getBalance();
            if (funder != null && balance.compareTo(minimum) < 0 && !address.equalsIgnoreCase(funder.getAddress())) {
                BigInteger amount = minimum.subtract(balance);
                new Transfer(web3j, transactionManager(web3j, chainId, funder, pollingMillis))
                        .sendFunds(address, new BigDecimal(amount), Convert.Unit.WEI, gas.getGasPrice(), BigInteger.valueOf(21_000))
                        .send();
                log("%s: funded %s with %s ETH", name, address, Convert.fromWei(new BigDecimal(amount), Convert.Unit.ETHER).toPlainString());
            } else if (funder == null && balance.signum() == 0 && gas.getGasPrice().signum() > 0) {
                throw new IllegalStateException(name + ": account " + address + " has no ether; set demo.fundingKey or "
                        + "bring funded accounts (demo.deployerKey, demo.aliceKey, demo.bobKey, demo.oracleKey)");
            }
        }
    }

    /* ------------------------------------ chains ------------------------------------ */

    private static Web3j connect(String name, String network, String rpc, long chainIdToStart, List<Process> nodes)
            throws Exception {
        Web3j web3j = Web3j.build(new HttpService(rpc));
        String client = clientVersion(web3j);
        if (client == null) {
            if (!isLocal(network)) {
                web3j.shutdown();
                throw new IllegalStateException("no node answers at " + rpc + " (" + network + " nodes are not started by the demo)");
            }
            nodes.add(startNode(network, URI.create(rpc).getPort(), chainIdToStart));
            client = waitForNode(web3j);
        }
        if (!client.toLowerCase().startsWith(expectedClient(network))) {
            web3j.shutdown();
            throw new IllegalStateException("network is " + network + ", but the node at " + rpc + " is " + client);
        }
        long chainId = chainId(web3j);
        log("%s: %s at %s, chain id %d%s", name, client, rpc, chainId,
                PUBLIC_CHAINS.containsKey(chainId) ? " (" + PUBLIC_CHAINS.get(chainId) + ")" : "");
        return web3j;
    }

    private static long chainId(Web3j web3j) throws IOException {
        return web3j.ethChainId().send().getChainId().longValue();
    }

    /**
     * {@code demo.gas=auto}: dynamic EIP-1559 fees (base fee and priority fee of the node, gas limit estimated per
     * transaction) on known public chains, otherwise a static provider with twice the gas price of the node (local and
     * private chains, also chains without fees).
     */
    private static ContractGasProvider gasProvider(Web3j web3j, long chainId) throws IOException {
        String mode = setting("demo.gas", "auto");
        boolean dynamic = switch (mode) {
            case "auto" -> PUBLIC_CHAINS.containsKey(chainId);
            case "dynamic" -> true;
            case "static" -> false;
            default -> throw new IllegalArgumentException("unknown demo.gas " + mode + " (auto | dynamic | static)");
        };
        if (dynamic) {
            log("chain %d: dynamic EIP-1559 gas provider", chainId);
            return new DynamicEIP1559GasProvider(web3j, chainId) {
                // web3j 6.1 estimates with the fixed nonce 1, which Besu rejects ("nonce too low"), so the estimate runs
                // without nonce; 25 % more gas leaves room for the oracle callbacks
                @Override
                public BigInteger getGasLimit(Transaction transaction) {
                    BigInteger value = transaction.getValue() == null ? null : Numeric.decodeQuantity(transaction.getValue());
                    Transaction withoutNonce = transaction.getTo() == null
                            ? Transaction.createContractTransaction(transaction.getFrom(), null, null, null, value, transaction.getData())
                            : Transaction.createFunctionCallTransaction(transaction.getFrom(), null, null, null,
                                    transaction.getTo(), value, transaction.getData());
                    return super.getGasLimit(withoutNonce).multiply(BigInteger.valueOf(5)).divide(BigInteger.valueOf(4));
                }
            };
        }
        BigInteger gasPrice = web3j.ethGasPrice().send().getGasPrice().multiply(BigInteger.TWO);
        log("chain %d: static gas price %s gwei", chainId, Convert.fromWei(new BigDecimal(gasPrice), Convert.Unit.GWEI).toPlainString());
        return new StaticGasProvider(gasPrice, GAS_LIMIT);
    }

    private static TransactionManager transactionManager(Web3j web3j, long chainId, Credentials credentials, long pollingMillis) {
        // web3j polls the receipt every 15 s by default, too slow for local nodes
        return new RawTransactionManager(web3j, credentials, chainId,
                new PollingTransactionReceiptProcessor(web3j, pollingMillis, (int) (RECEIPT_TIMEOUT_MILLIS / pollingMillis)));
    }

    private static boolean isLocal(String network) {
        return network.equals("hardhat") || network.equals("anvil");
    }

    private static List<String> nodeCommand(String network, int port, long chainId) {
        return switch (network) {
            // chain id via HARDHAT_CHAIN_ID, see hardhat.config.js
            case "hardhat" -> List.of("npx", "hardhat", "node", "--port", String.valueOf(port));
            case "anvil" -> List.of("anvil", "--port", String.valueOf(port), "--chain-id", String.valueOf(chainId));
            default -> throw new IllegalArgumentException("the demo starts only hardhat and anvil nodes, not " + network);
        };
    }

    // prefix of web3_clientVersion, e.g. "HardhatNetwork/2.22.19/...", "anvil/v1.10.1" or "besu/v26.7.1/..."
    private static String expectedClient(String network) {
        return switch (network) {
            case "hardhat" -> "hardhatnetwork";
            case "anvil" -> "anvil";
            case "besu" -> "besu";
            case "external" -> "";
            default -> throw new IllegalArgumentException("unknown network " + network + " (hardhat | anvil | besu | external)");
        };
    }

    private static Process startNode(String network, int port, long chainId) throws IOException {
        List<String> command = nodeCommand(network, port, chainId);
        File logFile = new File("target", network + "-" + port + "-node.log");
        logFile.getParentFile().mkdirs();
        log("no node at port %d, starting %s, chain id %d (log %s)", port, String.join(" ", command), chainId, logFile);
        ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(logFile);
        builder.environment().put("HARDHAT_CHAIN_ID", String.valueOf(chainId));
        try {
            return builder.start();
        } catch (IOException e) {
            throw new IOException("cannot start " + command.getFirst() + " (Anvil requires Foundry: https://getfoundry.sh)", e);
        }
    }

    private static String waitForNode(Web3j web3j) throws InterruptedException {
        for (int i = 0; i < 120; i++) {
            String client = clientVersion(web3j);
            if (client != null) {
                return client;
            }
            Thread.sleep(500);
        }
        throw new IllegalStateException("node did not start within 60 s");
    }

    private static String clientVersion(Web3j web3j) {
        try {
            return web3j.web3ClientVersion().send().getWeb3ClientVersion();
        } catch (IOException e) {
            return null;
        }
    }

    /* ------------------------------------ off-chain decryption oracle ------------------------------------ */

    // Key document K of the off-chain oracle (ERC-7573 rationale, ReleaseKey of the finmath decryption oracle): names the
    // contract that may request the decryption and the transaction, plus random data. The oracle publishes only enc(K)
    // and keccak256(K).
    private static byte[] keyDocument(long chainId, String contract, byte[] transaction) {
        Base64.Encoder base64 = Base64.getEncoder();
        return ("<releaseKey xmlns=\"" + KEY_NAMESPACE + "\" contract=\"" + caip10(chainId, contract)
                + "\" transaction=\"" + base64.encodeToString(transaction) + "\">"
                + base64.encodeToString(randomBytes(32)) + "</releaseKey>").getBytes(StandardCharsets.UTF_8);
    }

    // The oracle releases a key only to the contract and for the transaction named in its key document.
    private static boolean isEligible(byte[] key, long chainId, String requester, byte[] transaction) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        Element releaseKey = factory.newDocumentBuilder().parse(new ByteArrayInputStream(key)).getDocumentElement();
        return KEY_NAMESPACE.equals(releaseKey.getNamespaceURI())
                && caip10(chainId, requester).equalsIgnoreCase(releaseKey.getAttribute("contract"))
                && Arrays.equals(transaction, Base64.getDecoder().decode(releaseKey.getAttribute("transaction")));
    }

    private static String caip10(long chainId, String address) {
        return "eip155:" + chainId + ":" + address.toLowerCase();
    }

    private static byte[] encrypt(PublicKey oraclePublicKey, byte[] key) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(RSA_CIPHER);
        cipher.init(Cipher.ENCRYPT_MODE, oraclePublicKey, OAEP_SHA256);
        return cipher.doFinal(key);
    }

    private static byte[] decrypt(PrivateKey oraclePrivateKey, byte[] encryptedKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(RSA_CIPHER);
        cipher.init(Cipher.DECRYPT_MODE, oraclePrivateKey, OAEP_SHA256);
        return cipher.doFinal(encryptedKey);
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    private static void log(String format, Object... args) {
        System.out.println("[demo] " + String.format(format, args));
    }
}
