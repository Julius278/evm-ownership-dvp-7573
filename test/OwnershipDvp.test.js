const { expect } = require("chai");
const { ethers } = require("hardhat");
const { loadFixture } = require("@nomicfoundation/hardhat-network-helpers");

// Roles:
// - alice owns the OwnedAsset and sells its ownership for PRICE tokens (decryption leg: from, locking leg: to)
// - bob pays PRICE tokens and receives the ownership (decryption leg: to, locking leg: from)
// - oracle stands in for the ERC-7573 decryption oracle
const PRICE = ethers.parseUnits("100", 18);
const ID = 1n;
const TRANSACTION = ethers.toUtf8Bytes("trade-0001");
const coder = ethers.AbiCoder.defaultAbiCoder();

// Test stand-in for the decryption oracle: the "encryption" is a tagged encoding that only the oracle maps back to
// the key. A real oracle encrypts the key with its public key (key format with contract and transaction).
function newKeyPair() {
  const executionKey = ethers.randomBytes(32);
  const cancellationKey = ethers.randomBytes(32);
  const encrypt = (key) => coder.encode(["string", "bytes"], ["oracle-encrypted", key]);
  return {
    executionKey,
    cancellationKey,
    encryptedExecutionKey: encrypt(executionKey),
    encryptedCancellationKey: encrypt(cancellationKey),
    hashedExecutionKey: ethers.keccak256(executionKey),
    hashedCancellationKey: ethers.keccak256(cancellationKey),
    decrypt: (encrypted) => coder.decode(["string", "bytes"], encrypted)[1]
  };
}

async function deployFixture() {
  const [deployer, alice, bob, oracle, mallory] = await ethers.getSigners();

  const token = await ethers.deployContract("PaymentToken", [deployer.address]);
  await token.mint(bob.address, PRICE);
  const asset = await ethers.deployContract("OwnedAsset", [alice.address, "Example asset"]);
  const locking = await ethers.deployContract("TokenLockingContract", [await token.getAddress()]);
  const decryption = await ethers.deployContract("OwnershipDecryptionContract", [await asset.getAddress(), oracle.address]);

  return { token, asset, locking, decryption, alice, bob, oracle, mallory, keys: newKeyPair() };
}

// Locking leg (payment): bob locks PRICE tokens for alice.
async function lockPayment({ token, locking, alice, bob, keys }) {
  await locking.connect(alice).inceptTransfer(ID, PRICE, bob.address, alice.address, TRANSACTION,
    keys.hashedCancellationKey, keys.encryptedCancellationKey);
  await token.connect(bob).approve(await locking.getAddress(), PRICE);
  await locking.connect(bob).confirmTransfer(ID, PRICE, bob.address, alice.address, TRANSACTION,
    keys.hashedExecutionKey, keys.encryptedExecutionKey);
}

// Decryption leg (ownership): bob incepts, alice confirms.
async function inceptAndConfirmOwnership({ decryption, alice, bob, keys }) {
  await decryption.connect(bob).inceptTransfer(ID, 1, alice.address, bob.address, TRANSACTION,
    keys.encryptedExecutionKey, keys.encryptedCancellationKey);
  await decryption.connect(alice).confirmTransfer(ID, 1, alice.address, bob.address, TRANSACTION,
    ethers.ZeroAddress, keys.encryptedExecutionKey, keys.encryptedCancellationKey);
}

// Decryption oracle: reads the requested encrypted key from the event and releases the decrypted key.
async function releaseRequestedKey({ decryption, oracle, keys }, tx) {
  const receipt = await tx.wait();
  const requested = receipt.logs
    .map((log) => { try { return decryption.interface.parseLog(log); } catch { return null; } })
    .find((event) => event && event.name === "TransferKeyRequested");
  const key = keys.decrypt(requested.args.encryptedKey);
  return decryption.connect(oracle).releaseKey(requested.args.id, key);
}

describe("Ownership DvP (ERC-7573)", function () {
  it("transfers the ownership against payment", async function () {
    const f = await loadFixture(deployFixture);
    const { token, asset, locking, decryption, alice, bob, keys } = f;

    await lockPayment(f);
    expect(await token.balanceOf(await locking.getAddress())).to.equal(PRICE);
    await inceptAndConfirmOwnership(f);

    // alice nominates the decryption contract and finalizes
    await asset.connect(alice).transferOwnership(await decryption.getAddress());
    const finalize = await decryption.connect(alice).transferAndDecrypt(ID);
    await expect(finalize).to.emit(decryption, "TransferKeyRequested")
      .withArgs(alice.address, ID, keys.encryptedExecutionKey);
    expect(await asset.owner()).to.equal(await decryption.getAddress());
    expect(await asset.pendingOwner()).to.equal(bob.address);

    // oracle releases the execution key
    await expect(releaseRequestedKey(f, finalize)).to.emit(decryption, "TransferKeyReleased")
      .withArgs(f.oracle.address, ID, true, ethers.hexlify(keys.executionKey));

    // alice claims the payment with the execution key, bob accepts the ownership
    await expect(locking.connect(alice).transferWithKey(ID, keys.executionKey))
      .to.emit(locking, "TokenClaimed").withArgs(ID, ethers.hexlify(keys.executionKey));
    await asset.connect(bob).acceptOwnership();

    expect(await token.balanceOf(alice.address)).to.equal(PRICE);
    expect(await token.balanceOf(bob.address)).to.equal(0);
    expect(await asset.owner()).to.equal(bob.address);
    await asset.connect(bob).setDescription("now owned by bob");
    await expect(asset.connect(alice).setDescription("x"))
      .to.be.revertedWithCustomError(asset, "OwnableUnauthorizedAccount");
  });

  it("requests the cancellation key if the owner did not hand over the ownership", async function () {
    const f = await loadFixture(deployFixture);
    const { token, asset, locking, decryption, alice, bob, keys } = f;

    await lockPayment(f);
    await inceptAndConfirmOwnership(f);

    // no nomination of the decryption contract -> failure
    const finalize = await decryption.connect(alice).transferAndDecrypt(ID);
    await expect(finalize).to.emit(decryption, "TransferKeyRequested")
      .withArgs(alice.address, ID, keys.encryptedCancellationKey);
    await expect(releaseRequestedKey(f, finalize)).to.emit(decryption, "TransferKeyReleased")
      .withArgs(f.oracle.address, ID, false, ethers.hexlify(keys.cancellationKey));

    await expect(locking.connect(bob).transferWithKey(ID, keys.cancellationKey))
      .to.emit(locking, "TokenReclaimed");
    expect(await token.balanceOf(bob.address)).to.equal(PRICE);
    expect(await asset.owner()).to.equal(alice.address);
  });

  it("lets the receiver cancel before the ownership is transferred", async function () {
    const f = await loadFixture(deployFixture);
    const { token, asset, locking, decryption, alice, bob, keys } = f;

    await lockPayment(f);
    await inceptAndConfirmOwnership(f);
    await asset.connect(alice).transferOwnership(await decryption.getAddress());

    const cancel = await decryption.connect(bob).cancelAndDecrypt(ID, 1, alice.address, bob.address, TRANSACTION,
      ethers.ZeroAddress, keys.encryptedExecutionKey, keys.encryptedCancellationKey);
    await expect(cancel).to.emit(decryption, "TransferKeyRequested")
      .withArgs(bob.address, ID, keys.encryptedCancellationKey);
    await releaseRequestedKey(f, cancel);
    await locking.connect(bob).transferWithKey(ID, keys.cancellationKey);

    // the leg is final, the nomination is not used and alice can revoke it
    await expect(decryption.connect(alice).transferAndDecrypt(ID))
      .to.be.revertedWithCustomError(decryption, "UnexpectedState");
    await asset.connect(alice).transferOwnership(ethers.ZeroAddress);
    expect(await asset.owner()).to.equal(alice.address);
    expect(await token.balanceOf(bob.address)).to.equal(PRICE);
  });

  describe("decryption contract checks", function () {
    it("requires the counterparty and identical arguments for the confirmation", async function () {
      const { decryption, alice, bob, keys } = await loadFixture(deployFixture);
      await decryption.connect(bob).inceptTransfer(ID, 1, alice.address, bob.address, TRANSACTION,
        keys.encryptedExecutionKey, keys.encryptedCancellationKey);

      await expect(decryption.connect(bob).confirmTransfer(ID, 1, alice.address, bob.address, TRANSACTION,
        ethers.ZeroAddress, keys.encryptedExecutionKey, keys.encryptedCancellationKey))
        .to.be.revertedWithCustomError(decryption, "CounterpartyRequired");
      await expect(decryption.connect(alice).confirmTransfer(ID, 1, alice.address, bob.address,
        ethers.toUtf8Bytes("other trade"), ethers.ZeroAddress, keys.encryptedExecutionKey, keys.encryptedCancellationKey))
        .to.be.revertedWithCustomError(decryption, "InceptionMismatch");
      await expect(decryption.connect(alice).confirmTransfer(ID, 1, alice.address, bob.address, TRANSACTION,
        bob.address, keys.encryptedExecutionKey, keys.encryptedCancellationKey))
        .to.be.revertedWithCustomError(decryption, "AsynchronousInceptionNotSupported");
    });

    it("rejects invalid inceptions", async function () {
      const { decryption, alice, bob, mallory, keys } = await loadFixture(deployFixture);
      const enc = [keys.encryptedExecutionKey, keys.encryptedCancellationKey];

      await expect(decryption.connect(bob).inceptTransfer(ID, 2, alice.address, bob.address, TRANSACTION, ...enc))
        .to.be.revertedWithCustomError(decryption, "InvalidAmount");
      await expect(decryption.connect(mallory).inceptTransfer(ID, 1, alice.address, bob.address, TRANSACTION, ...enc))
        .to.be.revertedWithCustomError(decryption, "NotAParticipant");
      await expect(decryption.connect(bob).inceptTransfer(ID, 1, alice.address, bob.address, TRANSACTION,
        keys.encryptedExecutionKey, keys.encryptedExecutionKey))
        .to.be.revertedWithCustomError(decryption, "EmptyOrEqualKeys");

      await decryption.connect(bob).inceptTransfer(ID, 1, alice.address, bob.address, TRANSACTION, ...enc);
      await expect(decryption.connect(bob).inceptTransfer(ID, 1, alice.address, bob.address, TRANSACTION, ...enc))
        .to.be.revertedWithCustomError(decryption, "IdAlreadyUsed");
    });

    it("lets only the owner finalize and only the oracle release keys", async function () {
      const f = await loadFixture(deployFixture);
      const { asset, decryption, alice, bob, mallory, keys } = f;
      await inceptAndConfirmOwnership(f);
      await asset.connect(alice).transferOwnership(await decryption.getAddress());

      await expect(decryption.connect(bob).transferAndDecrypt(ID))
        .to.be.revertedWithCustomError(decryption, "NotAParticipant");
      await decryption.connect(alice).transferAndDecrypt(ID);

      await expect(decryption.connect(mallory).releaseKey(ID, keys.executionKey))
        .to.be.revertedWithCustomError(decryption, "OnlyDecryptionOracle");
      await decryption.connect(f.oracle).releaseKey(ID, keys.executionKey);
      await expect(decryption.connect(f.oracle).releaseKey(ID, keys.executionKey))
        .to.be.revertedWithCustomError(decryption, "UnexpectedState");
    });

    it("does not let the receiver cancel after the ownership has been transferred", async function () {
      const f = await loadFixture(deployFixture);
      const { asset, decryption, alice, bob, keys } = f;
      await inceptAndConfirmOwnership(f);
      await asset.connect(alice).transferOwnership(await decryption.getAddress());
      await decryption.connect(alice).transferAndDecrypt(ID);

      await expect(decryption.connect(bob).cancelAndDecrypt(ID, 1, alice.address, bob.address, TRANSACTION,
        ethers.ZeroAddress, keys.encryptedExecutionKey, keys.encryptedCancellationKey))
        .to.be.revertedWithCustomError(decryption, "UnexpectedState");
    });
  });

  describe("locking contract checks", function () {
    it("rejects unknown keys and allows cancellation before locking", async function () {
      const f = await loadFixture(deployFixture);
      const { token, locking, alice, bob, keys } = f;

      await locking.connect(alice).inceptTransfer(ID, PRICE, bob.address, alice.address, TRANSACTION,
        keys.hashedCancellationKey, keys.encryptedCancellationKey);
      await locking.connect(bob).cancelTransfer(ID, PRICE, bob.address, alice.address, TRANSACTION,
        keys.hashedCancellationKey, keys.encryptedCancellationKey);
      await expect(locking.connect(bob).confirmTransfer(ID, PRICE, bob.address, alice.address, TRANSACTION,
        keys.hashedExecutionKey, keys.encryptedExecutionKey))
        .to.be.revertedWithCustomError(locking, "UnexpectedState");

      const ID2 = ID + 1n;
      await locking.connect(alice).inceptTransfer(ID2, PRICE, bob.address, alice.address, TRANSACTION,
        keys.hashedCancellationKey, keys.encryptedCancellationKey);
      await token.connect(bob).approve(await locking.getAddress(), PRICE);
      await locking.connect(bob).confirmTransfer(ID2, PRICE, bob.address, alice.address, TRANSACTION,
        keys.hashedExecutionKey, keys.encryptedExecutionKey);
      await expect(locking.transferWithKey(ID2, ethers.randomBytes(32)))
        .to.be.revertedWithCustomError(locking, "UnknownKey");
    });

    it("requires distinct buyer and seller keys", async function () {
      const f = await loadFixture(deployFixture);
      const { token, locking, alice, bob, keys } = f;
      await locking.connect(alice).inceptTransfer(ID, PRICE, bob.address, alice.address, TRANSACTION,
        keys.hashedCancellationKey, keys.encryptedCancellationKey);
      await token.connect(bob).approve(await locking.getAddress(), PRICE);
      await expect(locking.connect(bob).confirmTransfer(ID, PRICE, bob.address, alice.address, TRANSACTION,
        keys.hashedCancellationKey, keys.encryptedCancellationKey))
        .to.be.revertedWithCustomError(locking, "InvalidKeyHash");
    });
  });
});
