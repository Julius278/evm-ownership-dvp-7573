require("@nomicfoundation/hardhat-ethers");
require("@nomicfoundation/hardhat-chai-matchers");

// The contracts (./src/main/resources/contracts) are compiled by Hardhat (tests, local dev chain) and by Maven
// (web3j-maven-plugin -> Java wrappers for the demo). Build output goes to ./target like the Maven build.
module.exports = {
  solidity: {
    version: "0.8.28",
    settings: {
      optimizer: { enabled: true, runs: 200 }
    }
  },
  paths: {
    sources: "./src/main/resources/contracts",
    tests: "./test",
    cache: "./target/hardhat/cache",
    artifacts: "./target/hardhat/artifacts"
  },
  networks: {
    hardhat: {
      // the Java demo starts a second node with another chain id (HARDHAT_CHAIN_ID) as payment chain
      chainId: Number(process.env.HARDHAT_CHAIN_ID ?? 31337)
    }
  }
};
