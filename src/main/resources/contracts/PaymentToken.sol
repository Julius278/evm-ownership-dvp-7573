// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

/*
 * Provenance: own development (evm-ownership-dvp-7573).
 * Uses OpenZeppelin Contracts 5.1.0 (MIT): ERC20, Ownable, unchanged via import.
 */

/**
 * @title PaymentToken
 * @notice Simple ERC-20 used as payment leg in the tests and the demo. Only the owner can mint.
 */
contract PaymentToken is ERC20, Ownable {
    constructor(address initialOwner) ERC20("Payment Token", "PAY") Ownable(initialOwner) {}

    function mint(address to, uint256 amount) external onlyOwner {
        _mint(to, amount);
    }
}
