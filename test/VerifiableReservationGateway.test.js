const { expect } = require("chai");
const { ethers, network } = require("hardhat");

describe("VerifiableReservationGateway", function () {
  const policyRoot = ethers.utils.id("policy-root-v1");
  const scope = ethers.utils.id("plc-cell-a/registers-40001-40016");
  const operationKey = ethers.utils.id("device-1/epoch-7/counter-42");
  const requestHash = ethers.utils.id("modbus-write-request");

  async function expectRevert(promise, reasonFragment) {
    try {
      await promise;
      expect.fail(`expected revert containing ${reasonFragment}`);
    } catch (error) {
      const noArgSelector = ethers.utils.id(`${reasonFragment}()`).slice(0, 10);
      expect(
        error.message.includes(reasonFragment) || error.message.includes(noArgSelector),
        error.message
      ).to.equal(true);
    }
  }

  async function deployFixture() {
    const [admin, gatewayA, gatewayB, fep, outsider] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("VerifiableReservationGateway");
    const ledger = await Factory.deploy();
    await ledger.deployed();
    await ledger.setGateway(gatewayA.address, true);
    await ledger.setGateway(gatewayB.address, true);
    await ledger.setFepSigner(fep.address, true);
    return { ledger, admin, gatewayA, gatewayB, fep, outsider, Factory };
  }

  async function publishActivePolicy(ledger, root = policyRoot, version = 1, lifetime = 3600) {
    const block = await ethers.provider.getBlock("latest");
    await ledger.publishPolicy(root, version, block.timestamp, block.timestamp + lifetime);
  }

  async function reserveDefault(ledger, gateway, key = operationKey, hash = requestHash, targetScope = scope) {
    await ledger.connect(gateway).reserve(key, hash, targetScope, policyRoot, 60);
    return ledger.getReservation(key);
  }

  async function signReceipt(ledger, fep, key, fence, receiptHash) {
    const payloadHash = await ledger.executionReceiptPayloadHash(key, fence, receiptHash);
    return fep.signMessage(ethers.utils.arrayify(payloadHash));
  }

  async function advance(seconds) {
    await network.provider.send("evm_increaseTime", [seconds]);
    await network.provider.send("evm_mine");
  }

  it("enforces administration and policy-publisher roles", async function () {
    const { ledger, gatewayA, outsider } = await deployFixture();
    const block = await ethers.provider.getBlock("latest");

    await expectRevert(ledger.connect(outsider).setGateway(outsider.address, true), "OnlyAdmin");
    await expectRevert(
      ledger.connect(gatewayA).publishPolicy(policyRoot, 1, block.timestamp, block.timestamp + 100),
      "OnlyPolicyPublisher"
    );

    await ledger.setPolicyPublisher(gatewayA.address, true);
    await ledger.connect(gatewayA).publishPolicy(policyRoot, 1, block.timestamp, block.timestamp + 100);
    expect(await ledger.isPolicyActive(policyRoot)).to.equal(true);
  });

  it("rejects duplicate roots, non-increasing versions, and inactive policy windows", async function () {
    const { ledger } = await deployFixture();
    const block = await ethers.provider.getBlock("latest");
    await ledger.publishPolicy(policyRoot, 2, block.timestamp, block.timestamp + 100);

    await expectRevert(
      ledger.publishPolicy(policyRoot, 3, block.timestamp, block.timestamp + 100),
      "PolicyAlreadyPublished"
    );
    await expectRevert(
      ledger.publishPolicy(ethers.utils.id("older-policy"), 2, block.timestamp, block.timestamp + 100),
      "PolicyVersionNotIncreasing"
    );
    await expectRevert(
      ledger.publishPolicy(ethers.utils.id("expired-policy"), 3, block.timestamp - 2, block.timestamp - 1),
      "InvalidPolicyWindow"
    );
  });

  it("reserves an operation and advances fencing tokens monotonically per scope", async function () {
    const { ledger, gatewayA } = await deployFixture();
    await publishActivePolicy(ledger);

    const firstKey = ethers.utils.id("op-1");
    const secondKey = ethers.utils.id("op-2");
    const otherScope = ethers.utils.id("plc-cell-b");
    await reserveDefault(ledger, gatewayA, firstKey, ethers.utils.id("request-1"));
    await reserveDefault(ledger, gatewayA, secondKey, ethers.utils.id("request-2"));
    await reserveDefault(ledger, gatewayA, ethers.utils.id("op-3"), ethers.utils.id("request-3"), otherScope);

    expect((await ledger.getReservation(firstKey)).fence.toNumber()).to.equal(1);
    expect((await ledger.getReservation(secondKey)).fence.toNumber()).to.equal(2);
    expect((await ledger.getReservation(ethers.utils.id("op-3"))).fence.toNumber()).to.equal(1);
    expect((await ledger.scopeFence(scope)).toNumber()).to.equal(2);
  });

  it("rejects unauthorized reservations, invalid leases, and unpublished policies", async function () {
    const { ledger, gatewayA, outsider } = await deployFixture();
    await expectRevert(
      ledger.connect(outsider).reserve(operationKey, requestHash, scope, policyRoot, 60),
      "OnlyGateway"
    );
    await expectRevert(
      ledger.connect(gatewayA).reserve(operationKey, requestHash, scope, policyRoot, 60),
      "PolicyNotActive"
    );
    await publishActivePolicy(ledger);
    await expectRevert(
      ledger.connect(gatewayA).reserve(operationKey, requestHash, scope, policyRoot, 0),
      "InvalidLease"
    );
    await expectRevert(
      ledger.connect(gatewayA).reserve(operationKey, requestHash, scope, policyRoot, 86401),
      "InvalidLease"
    );
  });

  it("never permits an operation key to be rebound to a different request", async function () {
    const { ledger, gatewayA, gatewayB } = await deployFixture();
    await publishActivePolicy(ledger);
    await reserveDefault(ledger, gatewayA);
    await expectRevert(
      ledger
        .connect(gatewayB)
        .reserve(operationKey, ethers.utils.id("conflicting-request"), scope, policyRoot, 60),
      "OperationAlreadyExists"
    );
    expect((await ledger.getReservation(operationKey)).requestHash).to.equal(requestHash);
  });

  it("allows takeover only after expiry and assigns a larger scope fence", async function () {
    const { ledger, gatewayA, gatewayB } = await deployFixture();
    await publishActivePolicy(ledger);
    await reserveDefault(ledger, gatewayA);
    await expectRevert(ledger.connect(gatewayB).takeover(operationKey, 60), "LeaseStillActive");

    await advance(61);
    await ledger.connect(gatewayB).takeover(operationKey, 60);
    const reservation = await ledger.getReservation(operationKey);
    expect(reservation.owner).to.equal(gatewayB.address);
    expect(reservation.fence.toNumber()).to.equal(2);
    expect((await ledger.scopeFence(scope)).toNumber()).to.equal(2);
  });

  it("rejects same-owner renewal and takeover under an expired policy", async function () {
    const { ledger, gatewayA, gatewayB } = await deployFixture();
    await publishActivePolicy(ledger, policyRoot, 1, 30);
    await reserveDefault(ledger, gatewayA);
    await advance(61);
    await expectRevert(ledger.connect(gatewayA).takeover(operationKey, 60), "SameOwner");
    await expectRevert(ledger.connect(gatewayB).takeover(operationKey, 60), "PolicyNotActive");
  });

  it("excludes the previous owner and stale fence after takeover", async function () {
    const { ledger, gatewayA, gatewayB } = await deployFixture();
    await publishActivePolicy(ledger);
    await reserveDefault(ledger, gatewayA);
    await advance(61);
    await ledger.connect(gatewayB).takeover(operationKey, 60);

    await expectRevert(
      ledger.connect(gatewayA).finalizeFailure(operationKey, 1, ethers.utils.id("old-owner")),
      "NotReservationOwner"
    );
    await expectRevert(
      ledger.connect(gatewayB).finalizeFailure(operationKey, 1, ethers.utils.id("old-fence")),
      "StaleFence"
    );
  });

  it("finalizes success only with an authorized, reservation-bound FEP receipt", async function () {
    const { ledger, gatewayA, fep } = await deployFixture();
    await publishActivePolicy(ledger);
    const reservation = await reserveDefault(ledger, gatewayA);
    const receiptHash = ethers.utils.id("fep-receipt/admitted/backend-ok");
    const payloadHash = await ledger.executionReceiptPayloadHash(operationKey, reservation.fence, receiptHash);
    const signingDigest = await ledger.executionReceiptSigningDigest(operationKey, reservation.fence, receiptHash);
    expect(signingDigest).to.equal(ethers.utils.hashMessage(ethers.utils.arrayify(payloadHash)));

    const signature = await signReceipt(ledger, fep, operationKey, reservation.fence, receiptHash);
    await ledger.connect(gatewayA).finalizeSuccess(operationKey, reservation.fence, receiptHash, signature);
    const finalized = await ledger.getReservation(operationKey);
    expect(finalized.state).to.equal(3);
    expect(finalized.terminalHash).to.equal(receiptHash);
    expect(finalized.receiptSigner).to.equal(fep.address);
  });

  it("rejects unauthorized, malformed, and tampered receipt signatures", async function () {
    const { ledger, gatewayA, fep, outsider } = await deployFixture();
    await publishActivePolicy(ledger);
    const reservation = await reserveDefault(ledger, gatewayA);
    const receiptHash = ethers.utils.id("receipt-original");
    const tamperedHash = ethers.utils.id("receipt-tampered");

    const outsiderSignature = await signReceipt(ledger, outsider, operationKey, reservation.fence, receiptHash);
    await expectRevert(
      ledger.connect(gatewayA).finalizeSuccess(operationKey, reservation.fence, receiptHash, outsiderSignature),
      "UnauthorizedFepSigner"
    );
    await expectRevert(
      ledger.connect(gatewayA).finalizeSuccess(operationKey, reservation.fence, receiptHash, "0x1234"),
      "InvalidReceiptSignature"
    );
    const validForOriginal = await signReceipt(ledger, fep, operationKey, reservation.fence, receiptHash);
    await expectRevert(
      ledger.connect(gatewayA).finalizeSuccess(operationKey, reservation.fence, tamperedHash, validForOriginal),
      "UnauthorizedFepSigner"
    );
  });

  it("prevents a receipt signature from being replayed across contract domains", async function () {
    const { ledger, gatewayA, fep, Factory } = await deployFixture();
    await publishActivePolicy(ledger);
    const first = await reserveDefault(ledger, gatewayA);
    const receiptHash = ethers.utils.id("domain-bound-receipt");
    const signature = await signReceipt(ledger, fep, operationKey, first.fence, receiptHash);

    const secondLedger = await Factory.deploy();
    await secondLedger.deployed();
    await secondLedger.setGateway(gatewayA.address, true);
    await secondLedger.setFepSigner(fep.address, true);
    await publishActivePolicy(secondLedger);
    await reserveDefault(secondLedger, gatewayA);
    await expectRevert(
      secondLedger.connect(gatewayA).finalizeSuccess(operationKey, 1, receiptHash, signature),
      "UnauthorizedFepSigner"
    );
  });

  it("rejects success and failure finalization after lease expiry", async function () {
    const { ledger, gatewayA, fep } = await deployFixture();
    await publishActivePolicy(ledger);
    const reservation = await reserveDefault(ledger, gatewayA);
    const receiptHash = ethers.utils.id("late-receipt");
    const signature = await signReceipt(ledger, fep, operationKey, reservation.fence, receiptHash);
    await advance(61);
    await expectRevert(
      ledger.connect(gatewayA).finalizeSuccess(operationKey, reservation.fence, receiptHash, signature),
      "LeaseExpired"
    );
    await expectRevert(
      ledger.connect(gatewayA).finalizeFailure(operationKey, reservation.fence, ethers.utils.id("late-failure")),
      "LeaseExpired"
    );
  });

  it("makes failure and uncertainty terminal, while uncertainty can close an expired lease safely", async function () {
    const { ledger, gatewayA, gatewayB } = await deployFixture();
    await publishActivePolicy(ledger);
    await reserveDefault(ledger, gatewayA);
    await ledger.connect(gatewayA).finalizeFailure(operationKey, 1, ethers.utils.id("definite-failure"));
    expect((await ledger.getReservation(operationKey)).state).to.equal(4);
    await expectRevert(ledger.connect(gatewayB).takeover(operationKey, 60), "OperationNotReserved");

    const uncertainKey = ethers.utils.id("uncertain-op");
    await reserveDefault(ledger, gatewayA, uncertainKey, ethers.utils.id("uncertain-request"));
    await advance(61);
    await ledger.connect(gatewayA).markUncertain(uncertainKey, 2, ethers.utils.id("ack-lost"));
    expect((await ledger.getReservation(uncertainKey)).state).to.equal(2);
    await expectRevert(ledger.connect(gatewayB).takeover(uncertainKey, 60), "OperationNotReserved");
  });

  it("preserves unique keys and strictly increasing scope fences over 10,000 reservations", async function () {
    this.timeout(900000);
    const { ledger, gatewayA } = await deployFixture();
    // Hardhat advances block time for every transaction; keep this test policy
    // active across the complete 10,000-transition sequence.
    await publishActivePolicy(ledger, policyRoot, 1, 20000);

    for (let i = 0; i < 10000; i += 1) {
      const key = ethers.utils.keccak256(ethers.utils.defaultAbiCoder.encode(["string", "uint256"], ["property-op", i]));
      const hash = ethers.utils.keccak256(
        ethers.utils.defaultAbiCoder.encode(["string", "uint256"], ["property-request", i])
      );
      await ledger.connect(gatewayA).reserve(key, hash, scope, policyRoot, 60);
    }

    expect((await ledger.scopeFence(scope)).toNumber()).to.equal(10000);
  });
});
