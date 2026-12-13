// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract ZeroTrustIntentGateway {
    struct DeviceIdentity {
        bytes32 credentialHash;
        string networkBinding;
        uint8 trustLevel;
        uint64 revocationEpoch;
        bool active;
    }

    struct ServicePolicy {
        uint8 requiredTrustLevel;
        uint64 policyVersion;
        bool active;
    }

    struct AccessRecord {
        bytes32 deviceId;
        bytes32 serviceId;
        bytes32 requestHash;
        string intent;
        uint64 policyVersion;
        bool allowed;
        uint256 timestamp;
    }

    address public admin;

    mapping(address => bool) public authorizedGateways;
    mapping(bytes32 => DeviceIdentity) public devices;
    mapping(bytes32 => ServicePolicy) public servicePolicies;
    mapping(bytes32 => bool) public idempotencyKeys;
    mapping(bytes32 => bool) public requestFingerprints;
    mapping(bytes32 => AccessRecord) public accessRecords;

    event DeviceRegistered(bytes32 indexed deviceId, bytes32 credentialHash, string networkBinding, uint8 trustLevel);
    event DeviceRevoked(bytes32 indexed deviceId, uint64 revocationEpoch);
    event ServicePolicyUpdated(bytes32 indexed serviceId, uint8 requiredTrustLevel, uint64 policyVersion, bool active);
    event AccessEvaluated(bytes32 indexed deviceId, bytes32 indexed serviceId, string intent, bool allowed, string reason);
    event AccessAnchored(bytes32 indexed idempotencyKey, bytes32 indexed deviceId, bytes32 indexed serviceId, bool allowed);
    event SecurityAlertRecorded(bytes32 indexed alertId, bytes32 indexed deviceId, string alertType, bytes32 evidenceHash);
    event ReplayRejected(bytes32 indexed idempotencyKey, bytes32 indexed deviceId);
    event BatchAuditEvents(bytes32 indexed batchId, uint256 attempted, uint256 accepted);
    event GatewayAuthorizationUpdated(address indexed gateway, bool authorized);

    modifier onlyAdmin() {
        require(msg.sender == admin, "only admin");
        _;
    }

    modifier onlyGateway() {
        require(authorizedGateways[msg.sender], "only gateway");
        _;
    }

    constructor() {
        admin = msg.sender;
        authorizedGateways[msg.sender] = true;
        emit GatewayAuthorizationUpdated(msg.sender, true);
    }

    function setGateway(address gateway, bool authorized) external onlyAdmin {
        require(gateway != address(0), "zero gateway");
        authorizedGateways[gateway] = authorized;
        emit GatewayAuthorizationUpdated(gateway, authorized);
    }

    function registerDevice(
        bytes32 deviceId,
        bytes32 credentialHash,
        string calldata networkBinding,
        uint8 trustLevel
    ) external onlyAdmin {
        devices[deviceId] = DeviceIdentity({
            credentialHash: credentialHash,
            networkBinding: networkBinding,
            trustLevel: trustLevel,
            revocationEpoch: 0,
            active: true
        });
        emit DeviceRegistered(deviceId, credentialHash, networkBinding, trustLevel);
    }

    function revokeDevice(bytes32 deviceId, uint64 revocationEpoch) external onlyAdmin {
        DeviceIdentity storage device = devices[deviceId];
        device.active = false;
        device.revocationEpoch = revocationEpoch;
        emit DeviceRevoked(deviceId, revocationEpoch);
    }

    function setServicePolicy(
        bytes32 serviceId,
        uint8 requiredTrustLevel,
        bool active,
        uint64 policyVersion
    ) external onlyAdmin {
        servicePolicies[serviceId] = ServicePolicy({
            requiredTrustLevel: requiredTrustLevel,
            policyVersion: policyVersion,
            active: active
        });
        emit ServicePolicyUpdated(serviceId, requiredTrustLevel, policyVersion, active);
    }

    function evaluateAccess(
        bytes32 deviceId,
        bytes32 serviceId,
        string calldata intent,
        uint8 requestedTrustLevel,
        uint64 policyVersion
    ) public onlyGateway returns (bool allowed, string memory reason) {
        DeviceIdentity storage device = devices[deviceId];
        ServicePolicy storage policy = servicePolicies[serviceId];
        if (!device.active) {
            emit AccessEvaluated(deviceId, serviceId, intent, false, "device_revoked_or_unknown");
            return (false, "device_revoked_or_unknown");
        }
        if (!policy.active) {
            emit AccessEvaluated(deviceId, serviceId, intent, false, "service_policy_inactive");
            return (false, "service_policy_inactive");
        }
        if (policy.policyVersion != policyVersion) {
            emit AccessEvaluated(deviceId, serviceId, intent, false, "stale_policy_version");
            return (false, "stale_policy_version");
        }
        if (device.trustLevel < policy.requiredTrustLevel || requestedTrustLevel < policy.requiredTrustLevel) {
            emit AccessEvaluated(deviceId, serviceId, intent, false, "insufficient_trust_level");
            return (false, "insufficient_trust_level");
        }
        emit AccessEvaluated(deviceId, serviceId, intent, true, "allowed");
        return (true, "allowed");
    }

    function anchorAccessDecision(
        bytes32 idempotencyKey,
        bytes32 deviceId,
        bytes32 serviceId,
        string calldata intent,
        bytes32 requestHash,
        uint8 requestedTrustLevel,
        uint64 policyVersion
    ) external onlyGateway returns (bool allowed) {
        bytes32 fingerprint = _requestFingerprint(deviceId, serviceId, requestHash);
        if (idempotencyKeys[idempotencyKey] || requestFingerprints[fingerprint]) {
            emit ReplayRejected(idempotencyKey, deviceId);
            return false;
        }
        idempotencyKeys[idempotencyKey] = true;
        requestFingerprints[fingerprint] = true;
        (allowed, ) = evaluateAccess(deviceId, serviceId, intent, requestedTrustLevel, policyVersion);
        accessRecords[idempotencyKey] = AccessRecord({
            deviceId: deviceId,
            serviceId: serviceId,
            requestHash: requestHash,
            intent: intent,
            policyVersion: policyVersion,
            allowed: allowed,
            timestamp: block.timestamp
        });
        emit AccessAnchored(idempotencyKey, deviceId, serviceId, allowed);
    }

    function recordSecurityAlert(
        bytes32 alertId,
        bytes32 deviceId,
        string calldata alertType,
        bytes32 evidenceHash
    ) external onlyGateway returns (bool) {
        if (idempotencyKeys[alertId]) {
            emit ReplayRejected(alertId, deviceId);
            return false;
        }
        idempotencyKeys[alertId] = true;
        emit SecurityAlertRecorded(alertId, deviceId, alertType, evidenceHash);
        return true;
    }

    function batchAuditEvents(
        bytes32 batchId,
        bytes32[] calldata keys,
        bytes32[] calldata deviceIds,
        bytes32[] calldata serviceIds,
        string[] calldata intents,
        bytes32[] calldata requestHashes,
        uint8[] calldata requestedTrustLevels,
        uint64[] calldata policyVersions
    ) external onlyGateway returns (uint256 accepted) {
        require(keys.length == deviceIds.length, "length mismatch");
        require(keys.length == serviceIds.length, "length mismatch");
        require(keys.length == intents.length, "length mismatch");
        require(keys.length == requestHashes.length, "length mismatch");
        require(keys.length == requestedTrustLevels.length, "length mismatch");
        require(keys.length == policyVersions.length, "length mismatch");

        for (uint256 i = 0; i < keys.length; i++) {
            bytes32 fingerprint = _requestFingerprint(deviceIds[i], serviceIds[i], requestHashes[i]);
            if (idempotencyKeys[keys[i]] || requestFingerprints[fingerprint]) {
                emit ReplayRejected(keys[i], deviceIds[i]);
                continue;
            }
            idempotencyKeys[keys[i]] = true;
            requestFingerprints[fingerprint] = true;
            (bool allowed, ) = evaluateAccess(
                deviceIds[i],
                serviceIds[i],
                intents[i],
                requestedTrustLevels[i],
                policyVersions[i]
            );
            accessRecords[keys[i]] = AccessRecord({
                deviceId: deviceIds[i],
                serviceId: serviceIds[i],
                requestHash: requestHashes[i],
                intent: intents[i],
                policyVersion: policyVersions[i],
                allowed: allowed,
                timestamp: block.timestamp
            });
            accepted++;
            emit AccessAnchored(keys[i], deviceIds[i], serviceIds[i], allowed);
        }
        emit BatchAuditEvents(batchId, keys.length, accepted);
    }

    function _requestFingerprint(
        bytes32 deviceId,
        bytes32 serviceId,
        bytes32 requestHash
    ) internal view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), deviceId, serviceId, requestHash));
    }
}
