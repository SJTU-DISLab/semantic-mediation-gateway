const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("IntentGateway", function () {
  async function deployFixture() {
    const [admin, device, other] = await ethers.getSigners();
    const Gateway = await ethers.getContractFactory("IntentGateway");
    const gateway = await Gateway.deploy();
    await gateway.deployed();
    return { gateway, admin, device, other };
  }

  it("sets authorization and anchors a digest", async function () {
    const { gateway, device } = await deployFixture();
    await gateway.setDeviceAuth(device.address, "data-anchor", true);
    await gateway.setAuthLevel(device.address, 3);

    const key = ethers.utils.id("request-1");
    const digest = ethers.utils.id("payload-1");

    const tx = await gateway.anchorDigest(key, device.address, "data-anchor", digest, "offchain://payload-1", 2);
    const receipt = await tx.wait();
    expect(receipt.events.some((event) => event.event === "DigestAnchored")).to.equal(true);

    const record = await gateway.digests(digest);
    expect(record.device).to.equal(device.address);
    expect(record.service).to.equal("data-anchor");
  });

  it("emits DuplicateRejected for repeated idempotency keys", async function () {
    const { gateway, device } = await deployFixture();
    await gateway.setDeviceAuth(device.address, "data-anchor", true);
    await gateway.setAuthLevel(device.address, 3);

    const key = ethers.utils.id("request-2");
    const digest = ethers.utils.id("payload-2");

    await gateway.anchorDigest(key, device.address, "data-anchor", digest, "offchain://payload-2", 2);
    const tx = await gateway.anchorDigest(key, device.address, "data-anchor", digest, "offchain://payload-2", 2);
    const receipt = await tx.wait();
    expect(receipt.events.some((event) => event.event === "DuplicateRejected")).to.equal(true);
  });

  it("records a policy denial for unauthorized devices", async function () {
    const { gateway, other } = await deployFixture();
    const key = ethers.utils.id("request-3");
    const digest = ethers.utils.id("payload-3");

    const tx = await gateway.anchorDigest(key, other.address, "data-anchor", digest, "offchain://payload-3", 2);
    const receipt = await tx.wait();
    expect(receipt.events.some((event) => event.event === "AuditRecorded")).to.equal(true);
  });

  it("anchors only authorized entries in a batch", async function () {
    const { gateway, device, other } = await deployFixture();
    await gateway.setDeviceAuth(device.address, "data-anchor", true);
    await gateway.setAuthLevel(device.address, 3);
    await gateway.setAuthLevel(other.address, 1);

    const keys = [ethers.utils.id("batch-1"), ethers.utils.id("batch-2")];
    const devices = [device.address, other.address];
    const services = ["data-anchor", "data-anchor"];
    const digests = [ethers.utils.id("payload-a"), ethers.utils.id("payload-b")];
    const uris = ["offchain://payload-a", "offchain://payload-b"];
    const levels = [2, 2];

    const tx = await gateway.batchAnchorDigests(ethers.utils.id("batch"), keys, devices, services, digests, uris, levels);
    const receipt = await tx.wait();
    expect(receipt.events.some((event) => event.event === "BatchAnchored")).to.equal(true);

    const accepted = await gateway.digests(digests[0]);
    const rejected = await gateway.digests(digests[1]);
    expect(accepted.device).to.equal(device.address);
    expect(rejected.device).to.equal(ethers.constants.AddressZero);
  });
});
