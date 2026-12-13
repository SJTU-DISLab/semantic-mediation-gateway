const fs = require("fs");
const path = require("path");
const { ethers, network } = require("hardhat");


function median(values) {
  const ordered = [...values].sort((left, right) => left - right);
  const middle = Math.floor(ordered.length / 2);
  return ordered.length % 2 ? ordered[middle] : (ordered[middle - 1] + ordered[middle]) / 2;
}


async function record(rows, method, transaction, run) {
  const receipt = await (await transaction).wait();
  rows.push({
    method,
    run,
    gas_used: receipt.gasUsed.toNumber(),
    transaction_hash: receipt.transactionHash,
    block_number: receipt.blockNumber,
  });
  return receipt;
}


async function main() {
  const repetitions = Number(process.env.GAS_RUNS || "20");
  const outputDirectory = process.env.GAS_OUTPUT || "artifacts/local_prototype/results";
  const [admin, gatewayA, gatewayB, fep] = await ethers.getSigners();
  const Factory = await ethers.getContractFactory("VerifiableReservationGateway");
  const ledger = await Factory.deploy();
  const deployment = await ledger.deployTransaction.wait();
  const rows = [{
    method: "deploy",
    run: 1,
    gas_used: deployment.gasUsed.toNumber(),
    transaction_hash: deployment.transactionHash,
    block_number: deployment.blockNumber,
  }];

  await (await ledger.setGateway(gatewayA.address, true)).wait();
  await (await ledger.setGateway(gatewayB.address, true)).wait();
  await (await ledger.setFepSigner(fep.address, true)).wait();

  const latest = await ethers.provider.getBlock("latest");
  const policyRoots = [];
  for (let run = 1; run <= repetitions; run += 1) {
    const root = ethers.utils.id(`gas-policy-${run}`);
    policyRoots.push(root);
    await record(
      rows,
      "publishPolicy",
      ledger.publishPolicy(root, run, latest.timestamp, latest.timestamp + 86400),
      run
    );
  }
  const policyRoot = policyRoots[policyRoots.length - 1];
  const scope = ethers.utils.id("gas/plc-command/register-400-499");

  for (let run = 1; run <= repetitions; run += 1) {
    const key = ethers.utils.id(`gas-success-operation-${run}`);
    const requestHash = ethers.utils.id(`gas-success-request-${run}`);
    const reserveReceipt = await record(
      rows,
      "reserve",
      ledger.connect(gatewayA).reserve(key, requestHash, scope, policyRoot, 3600),
      run
    );
    const reservation = await ledger.getReservation(key);
    const receiptHash = ethers.utils.id(`gas-execution-receipt-${run}`);
    const payloadHash = await ledger.executionReceiptPayloadHash(key, reservation.fence, receiptHash);
    const signature = await fep.signMessage(ethers.utils.arrayify(payloadHash));
    await record(
      rows,
      "finalizeSuccess",
      ledger.connect(gatewayA).finalizeSuccess(key, reservation.fence, receiptHash, signature),
      run
    );
    if (!reserveReceipt.status) {
      throw new Error("reserve transaction failed");
    }
  }

  for (let run = 1; run <= repetitions; run += 1) {
    const key = ethers.utils.id(`gas-failure-operation-${run}`);
    const requestHash = ethers.utils.id(`gas-failure-request-${run}`);
    await (await ledger.connect(gatewayA).reserve(key, requestHash, scope, policyRoot, 3600)).wait();
    const reservation = await ledger.getReservation(key);
    await record(
      rows,
      "finalizeFailure",
      ledger.connect(gatewayA).finalizeFailure(key, reservation.fence, ethers.utils.id(`reason-${run}`)),
      run
    );
  }

  for (let run = 1; run <= repetitions; run += 1) {
    const key = ethers.utils.id(`gas-uncertain-operation-${run}`);
    const requestHash = ethers.utils.id(`gas-uncertain-request-${run}`);
    await (await ledger.connect(gatewayA).reserve(key, requestHash, scope, policyRoot, 3600)).wait();
    const reservation = await ledger.getReservation(key);
    await record(
      rows,
      "markUncertain",
      ledger.connect(gatewayA).markUncertain(key, reservation.fence, ethers.utils.id(`uncertain-${run}`)),
      run
    );
  }

  for (let run = 1; run <= repetitions; run += 1) {
    const key = ethers.utils.id(`gas-takeover-operation-${run}`);
    const requestHash = ethers.utils.id(`gas-takeover-request-${run}`);
    await (await ledger.connect(gatewayA).reserve(key, requestHash, scope, policyRoot, 60)).wait();
    await network.provider.send("evm_increaseTime", [61]);
    await network.provider.send("evm_mine");
    await record(rows, "takeover", ledger.connect(gatewayB).takeover(key, 3600), run);
  }

  const methods = [...new Set(rows.map((row) => row.method))];
  const summary = {};
  for (const method of methods) {
    const values = rows.filter((row) => row.method === method).map((row) => row.gas_used);
    summary[method] = {
      runs: values.length,
      median: median(values),
      min: Math.min(...values),
      max: Math.max(...values),
    };
  }

  fs.mkdirSync(outputDirectory, { recursive: true });
  const fields = ["method", "run", "gas_used", "transaction_hash", "block_number"];
  const csv = [fields.join(","), ...rows.map((row) => fields.map((field) => row[field]).join(","))].join("\n") + "\n";
  fs.writeFileSync(path.join(outputDirectory, "contract_receipts.csv"), csv, "utf8");
  fs.writeFileSync(
    path.join(outputDirectory, "contract_gas_summary.json"),
    JSON.stringify(
      {
        measurement_kind: "receipt-derived local Hardhat EVM gas",
        chain_id: (await ethers.provider.getNetwork()).chainId,
        contract_address: ledger.address,
        repetitions,
        gas: summary,
      },
      null,
      2
    ),
    "utf8"
  );
  console.log(JSON.stringify(summary, null, 2));
}


main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
