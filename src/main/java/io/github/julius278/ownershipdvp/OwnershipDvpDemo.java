package io.github.julius278.ownershipdvp;

import io.github.julius278.ownershipdvp.contracts.OwnedAsset;
import io.github.julius278.ownershipdvp.contracts.OwnershipDecryptionContract;
import io.github.julius278.ownershipdvp.contracts.PaymentToken;
import io.github.julius278.ownershipdvp.contracts.TokenLockingContract;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.Hash;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.methods.response.TransactionReceipt;
import org.web3j.protocol.http.HttpService;
import org.web3j.tx.RawTransactionManager;
import org.web3j.tx.TransactionManager;
import org.web3j.tx.gas.ContractGasProvider;
import org.web3j.tx.gas.StaticGasProvider;
import org.web3j.tx.response.PollingTransactionReceiptProcessor;
import org.web3j.utils.Convert;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.List;

/**
 * Runs one ERC-7573 delivery-versus-payment against a local development chain (Hardhat or Anvil):
 * Alice sells the ownership of an {@link OwnedAsset} (Ownable2Step) to Bob for 100 PAY tokens.
 *
 * <ul>
 *     <li>payment leg: {@link TokenLockingContract} locks Bob's tokens under the hashes of the execution and the
 *     cancellation key,</li>
 *     <li>delivery leg: {@link OwnershipDecryptionContract} transfers the ownership and requests the decryption of the
 *     execution key on success (otherwise of the cancellation key),</li>
 *     <li>decryption oracle: played by this demo; it holds an RSA key pair, the keys are encrypted with its public key
 *     (RSA-OAEP) and it decrypts and releases the requested key.</li>
 * </ul>
 *
 * Usage: {@code mvn compile exec:java [-Ddemo.network=hardhat|anvil] [-Ddemo.rpc=http://127.0.0.1:8545]}
 * <p>
 * {@code demo.network} selects the local chain. If no node answers at {@code demo.rpc}, the demo starts the selected one
 * ({@code npx hardhat node} or {@code anvil}, log in {@code target/<network>-node.log}) and stops it at the end.
 * If a node is already running, the demo checks that it is the selected one.
 */
public class OwnershipDvpDemo {

    // development accounts #0 - #3 of Hardhat and Anvil (same default mnemonic; public test keys, never use them on a
    // real network)
    private static final String DEPLOYER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    private static final String ALICE_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
    private static final String BOB_KEY = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
    private static final String ORACLE_KEY = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6";

    private static final ContractGasProvider GAS = new StaticGasProvider(
            Convert.toWei("20", Convert.Unit.GWEI).toBigInteger(), BigInteger.valueOf(6_000_000));
    private static final BigInteger PRICE = Convert.toWei("100", Convert.Unit.ETHER).toBigInteger();
    private static final BigInteger ONE_OWNERSHIP = BigInteger.ONE;
    private static final String NO_CALLBACK = "0x0000000000000000000000000000000000000000";

    // RSA-OAEP with SHA-256 for digest and MGF1 (set explicitly, the JDK default for MGF1 would be SHA-1)
    private static final int RSA_KEY_SIZE = 2048;
    private static final String RSA_CIPHER = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final OAEPParameterSpec OAEP_SHA256 =
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    public static void main(String[] args) throws Exception {
        String network = args.length > 0 ? args[0] : "hardhat";
        String rpc = args.length > 1 ? args[1] : "http://127.0.0.1:8545";
        Web3j web3j = Web3j.build(new HttpService(rpc));
        Process node = null;
        try {
            String client = clientVersion(web3j);
            if (client == null) {
                node = startNode(network, URI.create(rpc).getPort());
                client = waitForNode(web3j);
            }
            if (!client.toLowerCase().startsWith(expectedClient(network))) {
                throw new IllegalStateException("demo.network is " + network + ", but the node at " + rpc + " is " + client);
            }
            long chainId = web3j.ethChainId().send().getChainId().longValue();
            log("network %s: %s at %s, chain id %d", network, client, rpc, chainId);
            run(web3j, chainId);
        } finally {
            web3j.shutdown();
            if (node != null) {
                node.descendants().forEach(ProcessHandle::destroy);
                node.destroy();
            }
        }
    }

    static void run(Web3j web3j, long chainId) throws Exception {
        Credentials deployer = Credentials.create(DEPLOYER_KEY);
        Credentials alice = Credentials.create(ALICE_KEY);
        Credentials bob = Credentials.create(BOB_KEY);
        Credentials oracle = Credentials.create(ORACLE_KEY);
        log("alice (owner, receives payment) %s", alice.getAddress());
        log("bob   (payer, receives ownership) %s", bob.getAddress());

        // --- deployment -------------------------------------------------------------------------------------------
        TransactionManager deployerTx = transactionManager(web3j, chainId, deployer);
        PaymentToken token = PaymentToken.deploy(web3j, deployerTx, GAS, deployer.getAddress()).send();
        token.mint(bob.getAddress(), PRICE).send();
        OwnedAsset asset = OwnedAsset.deploy(web3j, deployerTx, GAS, alice.getAddress(), "Example asset").send();
        TokenLockingContract locking = TokenLockingContract.deploy(web3j, deployerTx, GAS, token.getContractAddress()).send();
        OwnershipDecryptionContract decryption = OwnershipDecryptionContract.deploy(
                web3j, deployerTx, GAS, asset.getContractAddress(), oracle.getAddress()).send();
        log("deployed asset %s, locking %s, decryption %s",
                asset.getContractAddress(), locking.getContractAddress(), decryption.getContractAddress());

        // --- keys: encrypted with the public key of the decryption oracle -----------------------------------------
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(RSA_KEY_SIZE);
        KeyPair oracleKeyPair = rsa.generateKeyPair();
        byte[] executionKey = randomBytes(32);
        byte[] cancellationKey = randomBytes(32);
        byte[] encryptedExecutionKey = encrypt(oracleKeyPair.getPublic(), executionKey);
        byte[] encryptedCancellationKey = encrypt(oracleKeyPair.getPublic(), cancellationKey);

        BigInteger id = BigInteger.ONE;
        byte[] transaction = "trade-0001".getBytes(StandardCharsets.UTF_8);

        // --- payment leg: alice incepts, bob confirms and locks his tokens ---------------------------------------
        TokenLockingContract lockingAlice = TokenLockingContract.load(locking.getContractAddress(), web3j, transactionManager(web3j, chainId, alice), GAS);
        TokenLockingContract lockingBob = TokenLockingContract.load(locking.getContractAddress(), web3j, transactionManager(web3j, chainId, bob), GAS);
        lockingAlice.inceptTransfer(id, PRICE, bob.getAddress(), alice.getAddress(), transaction,
                Hash.sha3(cancellationKey), encryptedCancellationKey).send();
        PaymentToken.load(token.getContractAddress(), web3j, transactionManager(web3j, chainId, bob), GAS)
                .approve(locking.getContractAddress(), PRICE).send();
        lockingBob.confirmTransfer(id, PRICE, bob.getAddress(), alice.getAddress(), transaction,
                Hash.sha3(executionKey), encryptedExecutionKey).send();
        log("payment locked: %s PAY", Convert.fromWei(token.balanceOf(locking.getContractAddress()).send().toString(), Convert.Unit.ETHER));

        // --- delivery leg: bob incepts, alice confirms, nominates the decryption contract and finalizes ---------
        OwnershipDecryptionContract decryptionAlice = OwnershipDecryptionContract.load(decryption.getContractAddress(), web3j, transactionManager(web3j, chainId, alice), GAS);
        OwnershipDecryptionContract decryptionBob = OwnershipDecryptionContract.load(decryption.getContractAddress(), web3j, transactionManager(web3j, chainId, bob), GAS);
        decryptionBob.inceptTransfer(id, ONE_OWNERSHIP, alice.getAddress(), bob.getAddress(), transaction,
                encryptedExecutionKey, encryptedCancellationKey).send();
        decryptionAlice.confirmTransfer(id, ONE_OWNERSHIP, alice.getAddress(), bob.getAddress(), transaction, NO_CALLBACK,
                encryptedExecutionKey, encryptedCancellationKey).send();

        OwnedAsset assetAlice = OwnedAsset.load(asset.getContractAddress(), web3j, transactionManager(web3j, chainId, alice), GAS);
        assetAlice.transferOwnership(decryption.getContractAddress()).send();
        TransactionReceipt finalized = decryptionAlice.transferAndDecrypt(id).send();
        log("ownership handed over: owner %s, pending owner %s", asset.owner().send(), asset.pendingOwner().send());

        // --- decryption oracle: decrypts the requested key and releases it ----------------------------------------
        byte[] requestedKey = OwnershipDecryptionContract.getTransferKeyRequestedEvents(finalized).getFirst().encryptedKey;
        OwnershipDecryptionContract decryptionOracle = OwnershipDecryptionContract.load(decryption.getContractAddress(), web3j, transactionManager(web3j, chainId, oracle), GAS);
        TransactionReceipt released = decryptionOracle.releaseKey(id, decrypt(oracleKeyPair.getPrivate(), requestedKey)).send();
        OwnershipDecryptionContract.TransferKeyReleasedEventResponse release =
                OwnershipDecryptionContract.getTransferKeyReleasedEvents(released).getFirst();
        log("key released, success=%s", release.success);

        // --- settlement: the released key settles the payment leg, bob accepts the ownership ---------------------
        lockingAlice.transferWithKey(id, release.key).send();
        OwnedAsset.load(asset.getContractAddress(), web3j, transactionManager(web3j, chainId, bob), GAS).acceptOwnership().send();

        BigInteger aliceBalance = token.balanceOf(alice.getAddress()).send();
        String newOwner = asset.owner().send();
        log("alice balance %s PAY, asset owner %s", Convert.fromWei(aliceBalance.toString(), Convert.Unit.ETHER), newOwner);
        if (!release.success || !Arrays.equals(release.key, executionKey)
                || !aliceBalance.equals(PRICE) || !newOwner.equalsIgnoreCase(bob.getAddress())) {
            throw new IllegalStateException("DvP did not settle as expected");
        }
        log("DvP settled: ownership to bob, payment to alice");
    }

    private static TransactionManager transactionManager(Web3j web3j, long chainId, Credentials credentials) {
        // Hardhat and Anvil mine instantly, poll the receipt every 100 ms instead of the web3j default of 15 s
        return new RawTransactionManager(web3j, credentials, chainId,
                new PollingTransactionReceiptProcessor(web3j, 100, 100));
    }

    private static List<String> nodeCommand(String network, int port) {
        return switch (network) {
            case "hardhat" -> List.of("npx", "hardhat", "node", "--port", String.valueOf(port));
            case "anvil" -> List.of("anvil", "--port", String.valueOf(port));
            default -> throw new IllegalArgumentException("unknown demo.network " + network + " (hardhat | anvil)");
        };
    }

    // prefix of web3_clientVersion, e.g. "HardhatNetwork/2.22.19/..." or "anvil/v1.10.1"
    private static String expectedClient(String network) {
        return switch (network) {
            case "hardhat" -> "hardhatnetwork";
            case "anvil" -> "anvil";
            default -> throw new IllegalArgumentException("unknown demo.network " + network + " (hardhat | anvil)");
        };
    }

    private static Process startNode(String network, int port) throws IOException {
        List<String> command = nodeCommand(network, port);
        File logFile = new File("target", network + "-node.log");
        logFile.getParentFile().mkdirs();
        log("no node running, starting %s (log %s)", String.join(" ", command), logFile);
        try {
            return new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(logFile).start();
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

    // ERC-7573: the keys are encrypted with the public key of the decryption oracle, so anybody can encrypt and only the
    // oracle can decrypt. Simplification: a real oracle encrypts a key document that also names the eligible decryption
    // contract and the transaction, and decrypts only for that contract.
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
