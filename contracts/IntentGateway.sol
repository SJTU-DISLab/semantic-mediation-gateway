// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract IntentGateway {
    struct DigestRecord {
        address device;
        string service;
        bytes32 digest;
        string uri;
        uint8 requiredAuthLevel;
        uint256 timestamp;
    }

    address public admin;

    mapping(address => mapping(string => bool)) private deviceAuth;
    mapping(address => uint8) public authLevel;
    mapping(bytes32 => DigestRecord) public digests;
    mapping(bytes32 => bool) public idempotencyKeys;

    event AccessChecked(address indexed device, string service, bool allowed, uint8 deviceLevel, uint8 requiredLevel);
    event DigestAnchored(bytes32 indexed idempotencyKey, address indexed device, bytes32 indexed digest, string uri);
    event BatchAnchored(bytes32 indexed batchId, uint256 attempted, uint256 accepted);
    event AuditRecorded(bytes32 indexed idempotencyKey, address indexed device, string eventType, bytes32 digest, bool allowed);
    event DuplicateRejected(bytes32 indexed idempotencyKey, address indexed device);

    modifier onlyAdmin() {
        require(msg.sender == admin, "only admin");
        _;
    }

    constructor() {
        admin = msg.sender;
    }

    function setDeviceAuth(address device, string calldata service, bool allowed) external onlyAdmin {
        deviceAuth[device][service] = allowed;
    }

    function setAuthLevel(address device, uint8 level) external onlyAdmin {
        authLevel[device] = level;
    }

    function checkAccess(address device, string calldata service, uint8 requiredLevel) public returns (bool) {
        bool allowed = deviceAuth[device][service] && authLevel[device] >= requiredLevel;
        emit AccessChecked(device, service, allowed, authLevel[device], requiredLevel);
        return allowed;
    }

    function anchorDigest(
        bytes32 idempotencyKey,
        address device,
        string calldata service,
        bytes32 digest,
        string calldata uri,
        uint8 requiredLevel
    ) external returns (bool) {
        if (idempotencyKeys[idempotencyKey]) {
            emit DuplicateRejected(idempotencyKey, device);
            return false;
        }

        idempotencyKeys[idempotencyKey] = true;
        bool allowed = checkAccess(device, service, requiredLevel);
        if (!allowed) {
            emit AuditRecorded(idempotencyKey, device, "policy_denied", digest, false);
            return false;
        }

        digests[digest] = DigestRecord({
            device: device,
            service: service,
            digest: digest,
            uri: uri,
            requiredAuthLevel: requiredLevel,
            timestamp: block.timestamp
        });

        emit DigestAnchored(idempotencyKey, device, digest, uri);
        return true;
    }

    function batchAnchorDigests(
        bytes32 batchId,
        bytes32[] calldata keys,
        address[] calldata devices,
        string[] calldata services,
        bytes32[] calldata digestValues,
        string[] calldata uris,
        uint8[] calldata requiredLevels
    ) external returns (uint256 accepted) {
        require(keys.length == devices.length, "length mismatch");
        require(keys.length == services.length, "length mismatch");
        require(keys.length == digestValues.length, "length mismatch");
        require(keys.length == uris.length, "length mismatch");
        require(keys.length == requiredLevels.length, "length mismatch");

        for (uint256 i = 0; i < keys.length; i++) {
            if (idempotencyKeys[keys[i]]) {
                emit DuplicateRejected(keys[i], devices[i]);
                continue;
            }

            idempotencyKeys[keys[i]] = true;
            bool allowed = checkAccess(devices[i], services[i], requiredLevels[i]);
            if (!allowed) {
                emit AuditRecorded(keys[i], devices[i], "policy_denied", digestValues[i], false);
                continue;
            }

            digests[digestValues[i]] = DigestRecord({
                device: devices[i],
                service: services[i],
                digest: digestValues[i],
                uri: uris[i],
                requiredAuthLevel: requiredLevels[i],
                timestamp: block.timestamp
            });
            accepted++;
            emit DigestAnchored(keys[i], devices[i], digestValues[i], uris[i]);
        }

        emit BatchAnchored(batchId, keys.length, accepted);
    }

    function recordAudit(
        bytes32 idempotencyKey,
        address device,
        string calldata eventType,
        bytes32 digest,
        bool allowed
    ) external returns (bool) {
        if (idempotencyKeys[idempotencyKey]) {
            emit DuplicateRejected(idempotencyKey, device);
            return false;
        }

        idempotencyKeys[idempotencyKey] = true;
        emit AuditRecorded(idempotencyKey, device, eventType, digest, allowed);
        return true;
    }
}
