const fs = require("fs");
const path = require("path");
const { ethers } = require("hardhat");

async function mined(transactionPromise, gas, name) {
  const transaction = await transactionPromise;
  const receipt = await transaction.wait();
  gas[name] = receipt.gasUsed.toString();
  return receipt;
}

async function main() {
  const [admin, gatewayA, gatewayB, fep] = await ethers.getSigners();
  const network = await ethers.provider.getNetwork();
  if (network.chainId !== 1337) {
    throw new Error(`expected QBFT chain 1337, got ${network.chainId}`);
  }

  const gas = {};
  const Factory = await ethers.getContractFactory("VerifiableReservationGateway", admin);
  const ledger = await Factory.deploy({ gasPrice: 0 });
  const deployment = await ledger.deployTransaction.wait();
  gas.deploy = deployment.gasUsed.toString();

  await mined(ledger.setGateway(gatewayA.address, true, { gasPrice: 0 }), gas, "setGatewayA");
  await mined(ledger.setGateway(gatewayB.address, true, { gasPrice: 0 }), gas, "setGatewayB");
  await mined(ledger.setFepSigner(fep.address, true, { gasPrice: 0 }), gas, "setFepSigner");

  const latest = await ethers.provider.getBlock("latest");
  const policyRoot = ethers.utils.id("local-smoke-policy-v1");
  await mined(
    ledger.publishPolicy(policyRoot, 1, latest.timestamp, latest.timestamp + 3600, { gasPrice: 0 }),
    gas,
    "publishPolicy"
  );

  const operationKey = ethers.utils.id("local-smoke/device-1/epoch-1/counter-1");
  const requestHash = ethers.utils.id("local-smoke/modbus-write");
  const scope = ethers.utils.id("plc-cell-a/register-40001");
  await mined(
    ledger.connect(gatewayA).reserve(operationKey, requestHash, scope, policyRoot, 120, { gasPrice: 0 }),
    gas,
    "reserve"
  );

  const reservation = await ledger.getReservation(operationKey);
  const receiptHash = ethers.utils.id("local-smoke/fep-admitted/backend-ok");
  const payloadHash = await ledger.executionReceiptPayloadHash(operationKey, reservation.fence, receiptHash);
  const signature = await fep.signMessage(ethers.utils.arrayify(payloadHash));
  await mined(
    ledger
      .connect(gatewayA)
      .finalizeSuccess(operationKey, reservation.fence, receiptHash, signature, { gasPrice: 0 }),
    gas,
    "finalizeSuccess"
  );

  const finalized = await ledger.getReservation(operationKey);
  if (finalized.state !== 3 || finalized.receiptSigner.toLowerCase() !== fep.address.toLowerCase()) {
    throw new Error("QBFT smoke operation did not reach signed SUCCEEDED state");
  }

  const result = {
        chainId: network.chainId,
        contract: ledger.address,
        blockNumber: await ethers.provider.getBlockNumber(),
        operationKey,
        fence: reservation.fence.toString(),
        state: "SUCCEEDED",
        receiptSigner: finalized.receiptSigner,
        gas,
        measurementKind: "four-validator single-host Besu QBFT receipt smoke"
      };
  const rendered = JSON.stringify(result, null, 2);
  if (process.env.QBFT_SMOKE_OUTPUT) {
    const output = path.resolve(process.env.QBFT_SMOKE_OUTPUT);
    fs.mkdirSync(path.dirname(output), { recursive: true });
    fs.writeFileSync(output, rendered + "\n", "utf8");
  }
  console.log(rendered);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
