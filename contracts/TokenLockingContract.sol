// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ILockingContract} from "@finmath.net/dvp/contracts/ILockingContract.sol";

/*
 * Provenance: own development (evm-ownership-dvp-7573), implements the ERC-7573 interface
 * ILockingContract (https://eips.ethereum.org/EIPS/eip-7573, CC0-1.0) from the npm package
 * @finmath.net/dvp 0.9.0 (https://github.com/finmath/finmath-smart-derivative-contract), imported unchanged.
 * Uses OpenZeppelin Contracts 5.1.0 (MIT): IERC20, SafeERC20, unchanged via import.
 */

/**
 * @title TokenLockingContract
 * @notice ERC-7573 locking contract for an ERC-20 token, used as payment leg against the ownership transfer
 * of OwnershipDecryptionContract.
 *
 * Mapping to ERC-7573:
 * - `from` ("seller" in the interface) holds and locks the tokens; it is the payer and receives the ownership,
 * - `to` ("buyer" in the interface) receives the tokens; it is the current owner of the asset contract,
 * - the buyer key is the success key, the seller key the failure key of the decryption contract,
 * - keys are hashed with keccak256: keyHashed = abi.encodePacked(keccak256(key)).
 *
 * A participant incepts, the counterparty confirms with identical arguments, and the tokens are taken from `from`
 * (allowance required). Whoever presents a released key afterwards (transferWithKey) settles the leg.
 */
contract TokenLockingContract is ILockingContract {
    using SafeERC20 for IERC20;

    enum State {
        None,
        Incepted,
        Locked,
        Claimed,
        Reclaimed,
        Cancelled
    }

    struct Transfer {
        State state;
        address from;
        address to;
        uint256 amount;
        address inceptedBy;
        bytes32 inceptionHash;
        bytes32 keyHashedSeller;
        bytes32 keyHashedBuyer;
    }

    /// @notice the locked token
    IERC20 public immutable token;

    mapping(uint256 => Transfer) private transfers;

    error InvalidAmount(int amount);
    error InvalidParticipants(address from, address to);
    error InvalidKeyHash();
    error IdAlreadyUsed(uint256 id);
    error UnexpectedState(uint256 id, State state);
    error NotAParticipant(address caller);
    error CounterpartyRequired(address caller);
    error InceptionMismatch(uint256 id);
    error UnknownKey(uint256 id);

    constructor(IERC20 token_) {
        token = token_;
    }

    function inceptTransfer(
        uint256 id,
        int amount,
        address from,
        address to,
        bytes memory transaction,
        bytes memory keyHashedSeller,
        bytes memory keyEncryptedSeller
    ) external override {
        if (amount <= 0) revert InvalidAmount(amount);
        if (from == address(0) || to == address(0) || from == to) revert InvalidParticipants(from, to);
        if (msg.sender != from && msg.sender != to) revert NotAParticipant(msg.sender);

        Transfer storage transfer = transfers[id];
        if (transfer.state != State.None) revert IdAlreadyUsed(id);

        transfer.state = State.Incepted;
        transfer.from = from;
        transfer.to = to;
        transfer.amount = uint256(amount);
        transfer.inceptedBy = msg.sender;
        transfer.inceptionHash = _inceptionHash(id, amount, from, to, transaction);
        transfer.keyHashedSeller = _toHash(keyHashedSeller);

        emit TransferIncepted(id, amount, from, to, transaction, keyHashedSeller, keyEncryptedSeller);
    }

    /// @dev Must be called by the counterparty of the inception, with identical arguments.
    function confirmTransfer(
        uint256 id,
        int amount,
        address from,
        address to,
        bytes memory transaction,
        bytes memory keyHashedBuyer,
        bytes memory keyEncryptedBuyer
    ) external override {
        Transfer storage transfer = _matching(id, amount, from, to, transaction);
        if (transfer.state != State.Incepted) revert UnexpectedState(id, transfer.state);
        if (msg.sender != from && msg.sender != to) revert NotAParticipant(msg.sender);
        if (msg.sender == transfer.inceptedBy) revert CounterpartyRequired(msg.sender);
        bytes32 hashedBuyer = _toHash(keyHashedBuyer);
        if (hashedBuyer == transfer.keyHashedSeller) revert InvalidKeyHash();

        transfer.keyHashedBuyer = hashedBuyer;
        transfer.state = State.Locked;
        token.safeTransferFrom(from, address(this), transfer.amount);

        emit TransferConfirmed(id, amount, from, to, transaction, keyHashedBuyer, keyEncryptedBuyer);
        emit TokenLocked(id);
    }

    /// @dev Either participant may cancel before the tokens are locked.
    function cancelTransfer(
        uint256 id,
        int amount,
        address from,
        address to,
        bytes memory transaction,
        bytes memory keyHashedSeller,
        bytes memory /* keyEncryptedSeller */
    ) external override {
        Transfer storage transfer = _matching(id, amount, from, to, transaction);
        if (transfer.state != State.Incepted) revert UnexpectedState(id, transfer.state);
        if (_toHash(keyHashedSeller) != transfer.keyHashedSeller) revert InceptionMismatch(id);
        if (msg.sender != from && msg.sender != to) revert NotAParticipant(msg.sender);

        transfer.state = State.Cancelled;
    }

    /// @dev Anyone may present a released key: the destination is fixed by the key.
    function transferWithKey(uint256 id, bytes memory key) external override {
        Transfer storage transfer = transfers[id];
        if (transfer.state != State.Locked) revert UnexpectedState(id, transfer.state);

        bytes32 hashedKey = keccak256(key);
        if (hashedKey == transfer.keyHashedBuyer) {
            transfer.state = State.Claimed;
            token.safeTransfer(transfer.to, transfer.amount);
            emit TokenClaimed(id, key);
        } else if (hashedKey == transfer.keyHashedSeller) {
            transfer.state = State.Reclaimed;
            token.safeTransfer(transfer.from, transfer.amount);
            emit TokenReclaimed(id, key);
        } else {
            revert UnknownKey(id);
        }
    }

    /// @notice state, participants and amount of a transfer leg
    function getTransfer(uint256 id) external view returns (State state, address from, address to, uint256 amount) {
        Transfer storage transfer = transfers[id];
        return (transfer.state, transfer.from, transfer.to, transfer.amount);
    }

    function _matching(uint256 id, int amount, address from, address to, bytes memory transaction)
        private view returns (Transfer storage transfer)
    {
        transfer = transfers[id];
        if (transfer.state == State.None || transfer.inceptionHash != _inceptionHash(id, amount, from, to, transaction)) {
            revert InceptionMismatch(id);
        }
    }

    function _inceptionHash(uint256 id, int amount, address from, address to, bytes memory transaction)
        private pure returns (bytes32)
    {
        return keccak256(abi.encode(id, amount, from, to, transaction));
    }

    function _toHash(bytes memory keyHashed) private pure returns (bytes32) {
        if (keyHashed.length != 32) revert InvalidKeyHash();
        return bytes32(keyHashed);
    }
}
