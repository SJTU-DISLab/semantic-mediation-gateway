require("@nomiclabs/hardhat-ethers");

// Deterministic accounts funded only by deploy/local/qbft/qbftConfigFile.json.
// Never fund or reuse these keys on another network.
const qbftAccounts = [
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
  "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"
];

module.exports = {
  paths: {
    artifacts: "./artifacts/hardhat",
    cache: "./cache/hardhat"
  },
  solidity: {
    version: "0.8.24",
    settings: {
      viaIR: true,
      optimizer: {
        enabled: true,
        runs: 200
      }
    }
  },
  networks: {
    hardhat: {
      chainId: 31337
    },
    localhost: {
      url: "http://127.0.0.1:8545",
      chainId: 31337
    },
    qbft: {
      url: process.env.QBFT_RPC_URL || "http://127.0.0.1:8545",
      chainId: 1337,
      accounts: qbftAccounts,
      gasPrice: 0,
      timeout: 60000
    }
  }
};
