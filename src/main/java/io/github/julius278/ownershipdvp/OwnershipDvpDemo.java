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
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Runs one ERC-7573 delivery-versus-payment against a local Hardhat node ({@code npm run node}):
 * Alice sells the ownership of an {@link OwnedAsset} (Ownable2Step) to Bob for 100 PAY tokens.
 *
 * <ul>
 *     <li>payment leg: {@link TokenLockingContract} locks Bob's tokens under the hashes of the execution and the
 *     cancellation key,</li>
 *     <li>delivery leg: {@link OwnershipDecryptionContract} transfers the ownership and requests the decryption of the
 *     execution key on success (otherwise of the cancellation key),</li>
 *     <li>decryption oracle: played by this demo; it encrypts the keys with AES-GCM and releases the requested key.</li>
 * </ul>
 *
 * Usage: {@code mvn compile exec:java [-Ddemo.rpc=http://127.0.0.1:8545]}
 */
public class OwnershipDvpDemo {

    // Hardhat development accounts #0 - #3 (public test keys, never use them on a real network)
    private static final String DEPLOYER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    private static final String ALICE_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
    private static final String BOB_KEY = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
    private static final String ORACLE_KEY = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6";

    private static final long CHAIN_ID = 31337;
    private static final ContractGasProvider GAS = new StaticGasProvider(
            Convert.toWei("20", Convert.Unit.GWEI).toBigInteger(), BigInteger.valueOf(6_000_000));
    private static final BigInteger PRICE = Convert.toWei("100", Convert.Unit.ETHER).toBigInteger();
    private static final BigInteger ONE_OWNERSHIP = BigInteger.ONE;
    private static final String NO_CALLBACK = "0x0000000000000000000000000000000000000000";

    public static void main(String[] args) throws Exception {
        String rpc = args.length > 0 ? args[0] : "http://127.0.0.1:8545";
        Web3j web3j = Web3j.build(new HttpService(rpc));
        try {
            run(web3j);
        } finally {
            web3j.shutdown();
        }
    }

    static void run(Web3j web3j) throws Exception {
        Credentials deployer = Credentials.create(DEPLOYER_KEY);
        Credentials alice = Credentials.create(ALICE_KEY);
        Credentials bob = Credentials.create(BOB_KEY);
        Credentials oracle = Credentials.create(ORACLE_KEY);
        log("alice (owner, receives payment) %s", alice.getAddress());
        log("bob   (payer, receives ownership) %s", bob.getAddress());

        // --- deployment -------------------------------------------------------------------------------------------
        TransactionManager deployerTx = transactionManager(web3j, deployer);
        PaymentToken token = PaymentToken.deploy(web3j, deployerTx, GAS, deployer.getAddress()).send();
        token.mint(bob.getAddress(), PRICE).send();
        OwnedAsset asset = OwnedAsset.deploy(web3j, deployerTx, GAS, alice.getAddress(), "Example asset").send();
        TokenLockingContract locking = TokenLockingContract.deploy(web3j, deployerTx, GAS, token.getContractAddress()).send();
        OwnershipDecryptionContract decryption = OwnershipDecryptionContract.deploy(
                web3j, deployerTx, GAS, asset.getContractAddress(), oracle.getAddress()).send();
        log("deployed asset %s, locking %s, decryption %s",
                asset.getContractAddress(), locking.getContractAddress(), decryption.getContractAddress());

        // --- keys (decryption oracle) -----------------------------------------------------------------------------
        SecretKey oracleSecret = KeyGenerator.getInstance("AES").generateKey();
        byte[] executionKey = randomBytes(32);
        byte[] cancellationKey = randomBytes(32);
        byte[] encryptedExecutionKey = encrypt(oracleSecret, executionKey);
        byte[] encryptedCancellationKey = encrypt(oracleSecret, cancellationKey);

        BigInteger id = BigInteger.ONE;
        byte[] transaction = "trade-0001".getBytes(StandardCharsets.UTF_8);

        // --- payment leg: alice incepts, bob confirms and locks his tokens ---------------------------------------
        TokenLockingContract lockingAlice = TokenLockingContract.load(locking.getContractAddress(), web3j, transactionManager(web3j, alice), GAS);
        TokenLockingContract lockingBob = TokenLockingContract.load(locking.getContractAddress(), web3j, transactionManager(web3j, bob), GAS);
        lockingAlice.inceptTransfer(id, PRICE, bob.getAddress(), alice.getAddress(), transaction,
                Hash.sha3(cancellationKey), encryptedCancellationKey).send();
        PaymentToken.load(token.getContractAddress(), web3j, transactionManager(web3j, bob), GAS)
                .approve(locking.getContractAddress(), PRICE).send();
        lockingBob.confirmTransfer(id, PRICE, bob.getAddress(), alice.getAddress(), transaction,
                Hash.sha3(executionKey), encryptedExecutionKey).send();
        log("payment locked: %s PAY", Convert.fromWei(token.balanceOf(locking.getContractAddress()).send().toString(), Convert.Unit.ETHER));

        // --- delivery leg: bob incepts, alice confirms, nominates the decryption contract and finalizes ---------
        OwnershipDecryptionContract decryptionAlice = OwnershipDecryptionContract.load(decryption.getContractAddress(), web3j, transactionManager(web3j, alice), GAS);
        OwnershipDecryptionContract decryptionBob = OwnershipDecryptionContract.load(decryption.getContractAddress(), web3j, transactionManager(web3j, bob), GAS);
        decryptionBob.inceptTransfer(id, ONE_OWNERSHIP, alice.getAddress(), bob.getAddress(), transaction,
                encryptedExecutionKey, encryptedCancellationKey).send();
        decryptionAlice.confirmTransfer(id, ONE_OWNERSHIP, alice.getAddress(), bob.getAddress(), transaction, NO_CALLBACK,
                encryptedExecutionKey, encryptedCancellationKey).send();

        OwnedAsset assetAlice = OwnedAsset.load(asset.getContractAddress(), web3j, transactionManager(web3j, alice), GAS);
        assetAlice.transferOwnership(decryption.getContractAddress()).send();
        TransactionReceipt finalized = decryptionAlice.transferAndDecrypt(id).send();
        log("ownership handed over: owner %s, pending owner %s", asset.owner().send(), asset.pendingOwner().send());

        // --- decryption oracle: decrypts the requested key and releases it ----------------------------------------
        byte[] requestedKey = OwnershipDecryptionContract.getTransferKeyRequestedEvents(finalized).getFirst().encryptedKey;
        OwnershipDecryptionContract decryptionOracle = OwnershipDecryptionContract.load(decryption.getContractAddress(), web3j, transactionManager(web3j, oracle), GAS);
        TransactionReceipt released = decryptionOracle.releaseKey(id, decrypt(oracleSecret, requestedKey)).send();
        OwnershipDecryptionContract.TransferKeyReleasedEventResponse release =
                OwnershipDecryptionContract.getTransferKeyReleasedEvents(released).getFirst();
        log("key released, success=%s", release.success);

        // --- settlement: the released key settles the payment leg, bob accepts the ownership ---------------------
        lockingAlice.transferWithKey(id, release.key).send();
        OwnedAsset.load(asset.getContractAddress(), web3j, transactionManager(web3j, bob), GAS).acceptOwnership().send();

        BigInteger aliceBalance = token.balanceOf(alice.getAddress()).send();
        String newOwner = asset.owner().send();
        log("alice balance %s PAY, asset owner %s", Convert.fromWei(aliceBalance.toString(), Convert.Unit.ETHER), newOwner);
        if (!release.success || !Arrays.equals(release.key, executionKey)
                || !aliceBalance.equals(PRICE) || !newOwner.equalsIgnoreCase(bob.getAddress())) {
            throw new IllegalStateException("DvP did not settle as expected");
        }
        log("DvP settled: ownership to bob, payment to alice");
    }

    private static TransactionManager transactionManager(Web3j web3j, Credentials credentials) {
        // Hardhat mines instantly, poll the receipt every 100 ms instead of the web3j default of 15 s
        return new RawTransactionManager(web3j, credentials, CHAIN_ID,
                new PollingTransactionReceiptProcessor(web3j, 100, 100));
    }

    // Demo encryption of the oracle: AES-GCM, IV prepended. A real ERC-7573 oracle encrypts a key document that also
    // names the eligible decryption contract and the transaction, and decrypts only for that contract.
    private static byte[] encrypt(SecretKey secret, byte[] plain) throws GeneralSecurityException {
        byte[] iv = randomBytes(12);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, secret, new GCMParameterSpec(128, iv));
        byte[] encrypted = cipher.doFinal(plain);
        byte[] result = Arrays.copyOf(iv, iv.length + encrypted.length);
        System.arraycopy(encrypted, 0, result, iv.length, encrypted.length);
        return result;
    }

    private static byte[] decrypt(SecretKey secret, byte[] encrypted) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, secret, new GCMParameterSpec(128, encrypted, 0, 12));
        return cipher.doFinal(encrypted, 12, encrypted.length - 12);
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
