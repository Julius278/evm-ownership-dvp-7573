// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {IDecryptionContract} from "@finmath.net/dvp/contracts/IDecryptionContract.sol";
import {IDecryptionContractInceptionCallback} from "@finmath.net/dvp/contracts/IDecryptionContractInceptionCallback.sol";

/*
 * Provenance: own development (evm-ownership-dvp-7573), implements the ERC-7573 interface
 * IDecryptionContract (https://eips.ethereum.org/EIPS/eip-7573, CC0-1.0) from the npm package
 * @finmath.net/dvp 0.9.0 (https://github.com/finmath/finmath-smart-derivative-contract), imported unchanged.
 * Uses OpenZeppelin Contracts 5.1.0 (MIT): Ownable2Step, unchanged via import.
 */

/**
 * @title OwnershipDecryptionContract
 * @notice ERC-7573 decryption contract whose transfer leg is the ownership transfer of an Ownable2Step
 * contract instead of a token transfer. The success key is requested only if the ownership has been
 * handed over to the receiver; otherwise (or on cancellation) the failure key is requested.
 *
 * Mapping to ERC-7573:
 * - `from` is the current owner of the asset contract (delivers the ownership),
 * - `to` is the new owner (receives the ownership; usually the payer on the locking side),
 * - `amount` MUST be 1 (one ownership), the asset contract is fixed per decryption contract instance,
 * - `transaction` is free application data (e.g. a trade reference) and is only stored and compared.
 *
 * Flow:
 * 1. A participant calls inceptTransfer, the counterparty confirms with identical arguments (confirmTransfer).
 * 2. The owner nominates this contract as pending owner of the asset (Ownable2Step.transferOwnership).
 *    Until step 3 the owner keeps full control and can revoke the nomination.
 * 3. The owner calls transferAndDecrypt: this contract accepts the ownership and nominates `to` as pending owner
 *    in the same transaction, then requests the success key. If the preconditions are not met, the failure key
 *    is requested instead.
 * 4. The decryption oracle releases the key via releaseKey; the key is presented to the locking contract.
 * 5. `to` calls acceptOwnership on the asset contract. Nobody else can do this, this contract has no further
 *    access to the asset.
 */
contract OwnershipDecryptionContract is IDecryptionContract {
    enum State {
        None,
        Incepted,
        Confirmed,
        SuccessKeyRequested,
        FailureKeyRequested,
        KeyReleased
    }

    struct Transfer {
        State state;
        address from;
        address to;
        address inceptedBy;
        bytes32 inceptionHash;
        bytes keyEncryptedSuccess;
        bytes keyEncryptedFailure;
    }

    /// @notice the contract whose ownership is transferred
    Ownable2Step public immutable asset;

    /// @notice the address allowed to release decrypted keys (decryption oracle)
    address public immutable decryptionOracle;

    mapping(uint256 => Transfer) private transfers;

    error InvalidAmount(int amount);
    error InvalidParticipants(address from, address to);
    error EmptyOrEqualKeys();
    error IdAlreadyUsed(uint256 id);
    error UnexpectedState(uint256 id, State state);
    error NotAParticipant(address caller);
    error CounterpartyRequired(address caller);
    error InceptionMismatch(uint256 id);
    error AsynchronousInceptionNotSupported();
    error OnlyDecryptionOracle(address caller);

    constructor(Ownable2Step asset_, address decryptionOracle_) {
        asset = asset_;
        decryptionOracle = decryptionOracle_;
    }

    function inceptTransfer(
        uint256 id,
        int amount,
        address from,
        address to,
        bytes memory transaction,
        bytes memory keyEncryptedSuccess,
        bytes memory keyEncryptedFailure
    ) external override {
        if (amount != 1) revert InvalidAmount(amount);
        if (from == address(0) || to == address(0) || from == to) revert InvalidParticipants(from, to);
        if (keyEncryptedSuccess.length == 0 || keyEncryptedFailure.length == 0
            || keccak256(keyEncryptedSuccess) == keccak256(keyEncryptedFailure)) revert EmptyOrEqualKeys();
        if (msg.sender != from && msg.sender != to) revert NotAParticipant(msg.sender);

        Transfer storage transfer = transfers[id];
        if (transfer.state != State.None) revert IdAlreadyUsed(id);

        transfer.state = State.Incepted;
        transfer.from = from;
        transfer.to = to;
        transfer.inceptedBy = msg.sender;
        transfer.inceptionHash = _inceptionHash(id, amount, from, to, transaction, keyEncryptedSuccess, keyEncryptedFailure);
        transfer.keyEncryptedSuccess = keyEncryptedSuccess;
        transfer.keyEncryptedFailure = keyEncryptedFailure;

        emit TransferIncepted(id, amount, from, to, transaction, keyEncryptedSuccess, keyEncryptedFailure);
    }

    /// @dev Must be called by the counterparty of the inception, with identical arguments.
    function confirmTransfer(
        uint256 id,
        int amount,
        address from,
        address to,
        bytes memory transaction,
        IDecryptionContractInceptionCallback callback,
        bytes memory keyEncryptedSuccess,
        bytes memory keyEncryptedFailure
    ) external override {
        Transfer storage transfer = _matching(id, amount, from, to, transaction, callback, keyEncryptedSuccess, keyEncryptedFailure);
        if (transfer.state != State.Incepted) revert UnexpectedState(id, transfer.state);
        if (msg.sender != from && msg.sender != to) revert NotAParticipant(msg.sender);
        if (msg.sender == transfer.inceptedBy) revert CounterpartyRequired(msg.sender);

        transfer.state = State.Confirmed;
        emit TransferConfirmed(id, amount, from, to, transaction, callback, keyEncryptedSuccess, keyEncryptedFailure);
    }

    /**
     * @dev Performs the ownership transfer. Only the current owner (`from`) may finalize, so a premature call by
     * the receiver cannot turn a not yet prepared delivery into a failure.
     */
    function transferAndDecrypt(uint256 id) external override {
        Transfer storage transfer = transfers[id];
        if (transfer.state != State.Confirmed) revert UnexpectedState(id, transfer.state);
        if (msg.sender != transfer.from) revert NotAParticipant(msg.sender);

        if (asset.owner() == transfer.from && asset.pendingOwner() == address(this)) {
            asset.acceptOwnership();
            asset.transferOwnership(transfer.to);
            transfer.state = State.SuccessKeyRequested;
            emit TransferKeyRequested(msg.sender, id, transfer.keyEncryptedSuccess);
        } else {
            transfer.state = State.FailureKeyRequested;
            emit TransferKeyRequested(msg.sender, id, transfer.keyEncryptedFailure);
        }
    }

    /// @dev Either participant may cancel as long as no key has been requested.
    function cancelAndDecrypt(
        uint256 id,
        int amount,
        address from,
        address to,
        bytes memory transaction,
        IDecryptionContractInceptionCallback callback,
        bytes memory keyEncryptedSuccess,
        bytes memory keyEncryptedFailure
    ) external override {
        Transfer storage transfer = _matching(id, amount, from, to, transaction, callback, keyEncryptedSuccess, keyEncryptedFailure);
        if (transfer.state != State.Incepted && transfer.state != State.Confirmed) revert UnexpectedState(id, transfer.state);
        if (msg.sender != from && msg.sender != to) revert NotAParticipant(msg.sender);

        transfer.state = State.FailureKeyRequested;
        emit TransferKeyRequested(msg.sender, id, keyEncryptedFailure);
    }

    /**
     * @dev The decrypted key cannot be verified here (only its encryption is known), the oracle is trusted to
     * decrypt the requested key. The key is released once.
     */
    function releaseKey(uint256 id, bytes memory key) external override {
        if (msg.sender != decryptionOracle) revert OnlyDecryptionOracle(msg.sender);
        Transfer storage transfer = transfers[id];
        bool success = transfer.state == State.SuccessKeyRequested;
        if (!success && transfer.state != State.FailureKeyRequested) revert UnexpectedState(id, transfer.state);

        transfer.state = State.KeyReleased;
        emit TransferKeyReleased(msg.sender, id, success, key);
    }

    /// @notice state and participants of a transfer leg
    function getTransfer(uint256 id) external view returns (State state, address from, address to) {
        Transfer storage transfer = transfers[id];
        return (transfer.state, transfer.from, transfer.to);
    }

    function _matching(
        uint256 id,
        int amount,
        address from,
        address to,
        bytes memory transaction,
        IDecryptionContractInceptionCallback callback,
        bytes memory keyEncryptedSuccess,
        bytes memory keyEncryptedFailure
    ) private view returns (Transfer storage transfer) {
        // only synchronous inceptions (IDecryptionContractWithKeyGeneration is not implemented)
        if (address(callback) != address(0)) revert AsynchronousInceptionNotSupported();
        transfer = transfers[id];
        if (transfer.state == State.None
            || transfer.inceptionHash != _inceptionHash(id, amount, from, to, transaction, keyEncryptedSuccess, keyEncryptedFailure)) {
            revert InceptionMismatch(id);
        }
    }

    function _inceptionHash(
        uint256 id,
        int amount,
        address from,
        address to,
        bytes memory transaction,
        bytes memory keyEncryptedSuccess,
        bytes memory keyEncryptedFailure
    ) private pure returns (bytes32) {
        return keccak256(abi.encode(id, amount, from, to, transaction, keyEncryptedSuccess, keyEncryptedFailure));
    }
}
