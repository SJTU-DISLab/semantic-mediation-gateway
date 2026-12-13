const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("ZeroTrustIntentGateway", function () {
  async function deployFixture() {
    const [admin, attacker] = await ethers.getSigners();
    const Gateway = await ethers.getContractFactory("ZeroTrustIntentGateway");
    const gateway = await Gateway.deploy();
    await gateway.deployed();
    return { gateway, admin, attacker };
  }

  const deviceId = ethers.utils.id("device-camera-01");
  const serviceId = ethers.utils.id("service-plc-command");
  const credentialHash = ethers.utils.id("credential-camera-01");

  it("registers devices and anchors allowed access decisions", async function () {
    const { gateway } = await deployFixture();
    await gateway.registerDevice(deviceId, credentialHash, "cell-a/camera-01", 3);
    await gateway.setServicePolicy(serviceId, 2, true, 1);

    const key = ethers.utils.id("access-1");
    const requestHash = ethers.utils.id("request-1");
    const tx = await gateway.anchorAccessDecision(key, deviceId, serviceId, "COMMAND_EXECUTION", requestHash, 3, 1);
    const receipt = await tx.wait();

    expect(receipt.events.some((event) => event.event === "AccessAnchored")).to.equal(true);
    const record = await gateway.accessRecords(key);
    expect(record.allowed).to.equal(true);
  });

  it("rejects revoked devices", async function () {
    const { gateway } = await deployFixture();
    await gateway.registerDevice(deviceId, credentialHash, "cell-a/camera-01", 3);
    await gateway.setServicePolicy(serviceId, 2, true, 1);
    await gateway.revokeDevice(deviceId, 2);

    const key = ethers.utils.id("access-2");
    const requestHash = ethers.utils.id("request-2");
    const tx = await gateway.anchorAccessDecision(key, deviceId, serviceId, "SERVICE_ACCESS", requestHash, 3, 1);
    const receipt = await tx.wait();

    expect(receipt.events.some((event) => event.event === "AccessEvaluated")).to.equal(true);
    const record = await gateway.accessRecords(key);
    expect(record.allowed).to.equal(false);
  });

  it("emits ReplayRejected for repeated idempotency keys", async function () {
    const { gateway } = await deployFixture();
    await gateway.registerDevice(deviceId, credentialHash, "cell-a/camera-01", 3);
    await gateway.setServicePolicy(serviceId, 2, true, 1);

    const key = ethers.utils.id("access-3");
    const requestHash = ethers.utils.id("request-3");
    await gateway.anchorAccessDecision(key, deviceId, serviceId, "SERVICE_ACCESS", requestHash, 3, 1);
    const tx = await gateway.anchorAccessDecision(key, deviceId, serviceId, "SERVICE_ACCESS", requestHash, 3, 1);
    const receipt = await tx.wait();

    expect(receipt.events.some((event) => event.event === "ReplayRejected")).to.equal(true);
  });

  it("rejects callers that are not authorized gateways", async function () {
    const { gateway, attacker } = await deployFixture();
    await gateway.registerDevice(deviceId, credentialHash, "cell-a/camera-01", 3);
    await gateway.setServicePolicy(serviceId, 2, true, 1);

    let reverted = false;
    try {
      await gateway
        .connect(attacker)
        .anchorAccessDecision(
          ethers.utils.id("attacker-key"),
          deviceId,
          serviceId,
          "SERVICE_ACCESS",
          ethers.utils.id("attacker-request"),
          3,
          1
        );
    } catch (error) {
      reverted = true;
      expect(error.message).to.include("only gateway");
    }
    expect(reverted).to.equal(true);
  });

  it("rejects the same request fingerprint under a different caller-supplied key", async function () {
    const { gateway } = await deployFixture();
    await gateway.registerDevice(deviceId, credentialHash, "cell-a/camera-01", 3);
    await gateway.setServicePolicy(serviceId, 2, true, 1);

    const requestHash = ethers.utils.id("same-request");
    await gateway.anchorAccessDecision(
      ethers.utils.id("first-key"),
      deviceId,
      serviceId,
      "SERVICE_ACCESS",
      requestHash,
      3,
      1
    );
    const tx = await gateway.anchorAccessDecision(
      ethers.utils.id("second-key"),
      deviceId,
      serviceId,
      "SERVICE_ACCESS",
      requestHash,
      3,
      1
    );
    const receipt = await tx.wait();

    expect(receipt.events.some((event) => event.event === "ReplayRejected")).to.equal(true);
  });

  it("records batched audit events", async function () {
    const { gateway } = await deployFixture();
    await gateway.registerDevice(deviceId, credentialHash, "cell-a/camera-01", 3);
    await gateway.setServicePolicy(serviceId, 2, true, 1);

    const keys = [ethers.utils.id("batch-a"), ethers.utils.id("batch-b")];
    const devices = [deviceId, deviceId];
    const services = [serviceId, serviceId];
    const intents = ["SERVICE_ACCESS", "COMMAND_EXECUTION"];
    const requestHashes = [ethers.utils.id("request-a"), ethers.utils.id("request-b")];
    const levels = [3, 3];
    const versions = [1, 1];

    const tx = await gateway.batchAuditEvents(
      ethers.utils.id("batch"),
      keys,
      devices,
      services,
      intents,
      requestHashes,
      levels,
      versions
    );
    const receipt = await tx.wait();
    expect(receipt.events.some((event) => event.event === "BatchAuditEvents")).to.equal(true);
  });
});
