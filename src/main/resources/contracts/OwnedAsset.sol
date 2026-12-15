// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";

/*
 * Provenance: own development (evm-ownership-dvp-7573).
 * Uses OpenZeppelin Contracts 5.1.0 (MIT): Ownable, Ownable2Step, unchanged via import.
 */

/**
 * @title OwnedAsset
 * @notice Example of a contract whose ownership is the traded asset. The owner controls an asset
 * description, standing in for any owner-only functionality (issuer rights, treasury, upgrade rights, ...).
 */
contract OwnedAsset is Ownable2Step {
    string public description;

    event DescriptionChanged(string description);

    constructor(address initialOwner, string memory description_) Ownable(initialOwner) {
        description = description_;
    }

    function setDescription(string calldata description_) external onlyOwner {
        description = description_;
        emit DescriptionChanged(description_);
    }
}
