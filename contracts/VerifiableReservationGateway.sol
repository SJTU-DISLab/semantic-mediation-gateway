// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Verifiable reservation and fencing ledger for supervised operations
/// @notice Linearizes high-risk operation ownership and accepts success only when
///         an authorized FEP signs a receipt bound to the current reservation.
contract VerifiableReservationGateway {
    enum ReservationState {
        NONE,
        RESERVED,
        UNCERTAIN,
        SUCCEEDED,
        FAILED
    }

    struct PolicyPublication {
        uint64 version;
        uint64 validFrom;
        uint64 validUntil;
        bool exists;
    }

    struct Reservation {
        bytes32 requestHash;
        bytes32 scope;
        bytes32 policyRoot;
        address owner;
        uint64 fence;
        uint64 leaseExpiresAt;
        uint64 reservationBlock;
        ReservationState state;
        bytes32 terminalHash;
        address receiptSigner;
    }

    uint64 public constant MIN_LEASE_SECONDS = 1;
    uint64 public constant MAX_LEASE_SECONDS = 1 days;

    bytes32 public constant EXECUTION_RECEIPT_TYPEHASH = keccak256(
        "ExecutionReceipt(uint256 chainId,address verifyingContract,bytes32 operationKey,bytes32 requestHash,bytes32 scope,uint64 fence,bytes32 policyRoot,uint64 reservationBlock,bytes32 receiptHash)"
    );

    // Lower half of the secp256k1 curve order; rejecting high-s signatures
    // removes signature malleability without an external library dependency.
    uint256 private constant _SECP256K1N_HALF =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    address public admin;
    uint64 public latestPolicyVersion;

    mapping(address => bool) public authorizedGateways;
    mapping(address => bool) public authorizedFepSigners;
    mapping(address => bool) public policyPublishers;
    mapping(bytes32 => PolicyPublication) public policies;
    mapping(bytes32 => uint64) public scopeFence;
    mapping(bytes32 => Reservation) private _reservations;

    event AdminTransferred(address indexed previousAdmin, address indexed newAdmin);
    event GatewayAuthorizationUpdated(address indexed gateway, bool authorized);
    event FepSignerAuthorizationUpdated(address indexed signer, bool authorized);
    event PolicyPublisherAuthorizationUpdated(address indexed publisher, bool authorized);
    event PolicyPublished(
        bytes32 indexed policyRoot,
        uint64 indexed version,
        uint64 validFrom,
        uint64 validUntil,
        address indexed publisher
    );
    event OperationReserved(
        bytes32 indexed operationKey,
        bytes32 indexed requestHash,
        bytes32 indexed scope,
        address owner,
        uint64 fence,
        bytes32 policyRoot,
        uint64 leaseExpiresAt,
        uint64 reservationBlock
    );
    event OperationTakenOver(
        bytes32 indexed operationKey,
        address indexed previousOwner,
        address indexed newOwner,
        uint64 fence,
        uint64 leaseExpiresAt,
        uint64 reservationBlock
    );
    event OperationMarkedUncertain(
        bytes32 indexed operationKey,
        uint64 indexed fence,
        bytes32 indexed evidenceHash
    );
    event OperationFinalized(
        bytes32 indexed operationKey,
        ReservationState indexed state,
        uint64 indexed fence,
        bytes32 terminalHash,
        address receiptSigner
    );

    error OnlyAdmin();
    error OnlyGateway();
    error OnlyPolicyPublisher();
    error ZeroAddress();
    error ZeroValue();
    error InvalidPolicyWindow();
    error PolicyVersionNotIncreasing(uint64 latestVersion, uint64 suppliedVersion);
    error PolicyAlreadyPublished(bytes32 policyRoot);
    error PolicyNotActive(bytes32 policyRoot);
    error InvalidLease(uint64 leaseSeconds);
    error OperationAlreadyExists(bytes32 operationKey, bytes32 existingRequestHash);
    error OperationNotReserved(bytes32 operationKey, ReservationState state);
    error LeaseStillActive(bytes32 operationKey, uint64 leaseExpiresAt);
    error LeaseExpired(bytes32 operationKey, uint64 leaseExpiresAt);
    error SameOwner();
    error NotReservationOwner(address expectedOwner, address caller);
    error StaleFence(uint64 expectedFence, uint64 suppliedFence);
    error InvalidReceiptSignature();
    error UnauthorizedFepSigner(address signer);

    modifier onlyAdmin() {
        if (msg.sender != admin) revert OnlyAdmin();
        _;
    }

    modifier onlyGateway() {
        if (!authorizedGateways[msg.sender]) revert OnlyGateway();
        _;
    }

    modifier onlyPolicyPublisher() {
        if (!policyPublishers[msg.sender]) revert OnlyPolicyPublisher();
        _;
    }

    constructor() {
        admin = msg.sender;
        authorizedGateways[msg.sender] = true;
        policyPublishers[msg.sender] = true;
        emit GatewayAuthorizationUpdated(msg.sender, true);
        emit PolicyPublisherAuthorizationUpdated(msg.sender, true);
    }

    function transferAdmin(address newAdmin) external onlyAdmin {
        if (newAdmin == address(0)) revert ZeroAddress();
        address previousAdmin = admin;
        admin = newAdmin;
        emit AdminTransferred(previousAdmin, newAdmin);
    }

    function setGateway(address gateway, bool authorized) external onlyAdmin {
        if (gateway == address(0)) revert ZeroAddress();
        authorizedGateways[gateway] = authorized;
        emit GatewayAuthorizationUpdated(gateway, authorized);
    }

    function setFepSigner(address signer, bool authorized) external onlyAdmin {
        if (signer == address(0)) revert ZeroAddress();
        authorizedFepSigners[signer] = authorized;
        emit FepSignerAuthorizationUpdated(signer, authorized);
    }

    function setPolicyPublisher(address publisher, bool authorized) external onlyAdmin {
        if (publisher == address(0)) revert ZeroAddress();
        policyPublishers[publisher] = authorized;
        emit PolicyPublisherAuthorizationUpdated(publisher, authorized);
    }

    function publishPolicy(
        bytes32 policyRoot,
        uint64 version,
        uint64 validFrom,
        uint64 validUntil
    ) external onlyPolicyPublisher {
        if (policyRoot == bytes32(0)) revert ZeroValue();
        if (policies[policyRoot].exists) revert PolicyAlreadyPublished(policyRoot);
        if (version <= latestPolicyVersion) {
            revert PolicyVersionNotIncreasing(latestPolicyVersion, version);
        }
        if (validUntil <= validFrom || validUntil <= block.timestamp) {
            revert InvalidPolicyWindow();
        }

        policies[policyRoot] = PolicyPublication({
            version: version,
            validFrom: validFrom,
            validUntil: validUntil,
            exists: true
        });
        latestPolicyVersion = version;
        emit PolicyPublished(policyRoot, version, validFrom, validUntil, msg.sender);
    }

    function isPolicyActive(bytes32 policyRoot) public view returns (bool) {
        PolicyPublication storage policy = policies[policyRoot];
        return
            policy.exists &&
            policy.validFrom <= block.timestamp &&
            block.timestamp < policy.validUntil;
    }

    function reserve(
        bytes32 operationKey,
        bytes32 requestHash,
        bytes32 scope,
        bytes32 policyRoot,
        uint64 leaseSeconds
    ) external onlyGateway returns (uint64 fence) {
        if (
            operationKey == bytes32(0) ||
            requestHash == bytes32(0) ||
            scope == bytes32(0) ||
            policyRoot == bytes32(0)
        ) revert ZeroValue();
        _validateLease(leaseSeconds);
        if (!isPolicyActive(policyRoot)) revert PolicyNotActive(policyRoot);

        Reservation storage existing = _reservations[operationKey];
        if (existing.state != ReservationState.NONE) {
            revert OperationAlreadyExists(operationKey, existing.requestHash);
        }

        fence = scopeFence[scope] + 1;
        scopeFence[scope] = fence;
        uint64 leaseExpiresAt = _checkedTimestamp(block.timestamp + leaseSeconds);
        uint64 reservationBlock = _checkedBlockNumber(block.number);
        _reservations[operationKey] = Reservation({
            requestHash: requestHash,
            scope: scope,
            policyRoot: policyRoot,
            owner: msg.sender,
            fence: fence,
            leaseExpiresAt: leaseExpiresAt,
            reservationBlock: reservationBlock,
            state: ReservationState.RESERVED,
            terminalHash: bytes32(0),
            receiptSigner: address(0)
        });

        emit OperationReserved(
            operationKey,
            requestHash,
            scope,
            msg.sender,
            fence,
            policyRoot,
            leaseExpiresAt,
            reservationBlock
        );
    }

    function takeover(
        bytes32 operationKey,
        uint64 leaseSeconds
    ) external onlyGateway returns (uint64 fence) {
        _validateLease(leaseSeconds);
        Reservation storage reservation = _requireReserved(operationKey);
        if (block.timestamp < reservation.leaseExpiresAt) {
            revert LeaseStillActive(operationKey, reservation.leaseExpiresAt);
        }
        if (msg.sender == reservation.owner) revert SameOwner();
        if (!isPolicyActive(reservation.policyRoot)) {
            revert PolicyNotActive(reservation.policyRoot);
        }

        address previousOwner = reservation.owner;
        fence = scopeFence[reservation.scope] + 1;
        scopeFence[reservation.scope] = fence;
        reservation.owner = msg.sender;
        reservation.fence = fence;
        reservation.leaseExpiresAt = _checkedTimestamp(block.timestamp + leaseSeconds);
        reservation.reservationBlock = _checkedBlockNumber(block.number);

        emit OperationTakenOver(
            operationKey,
            previousOwner,
            msg.sender,
            fence,
            reservation.leaseExpiresAt,
            reservation.reservationBlock
        );
    }

    function markUncertain(
        bytes32 operationKey,
        uint64 fence,
        bytes32 evidenceHash
    ) external onlyGateway {
        if (evidenceHash == bytes32(0)) revert ZeroValue();
        Reservation storage reservation = _requireCurrentOwnerAndFence(operationKey, fence);
        reservation.state = ReservationState.UNCERTAIN;
        reservation.terminalHash = evidenceHash;
        emit OperationMarkedUncertain(operationKey, fence, evidenceHash);
        emit OperationFinalized(
            operationKey,
            ReservationState.UNCERTAIN,
            fence,
            evidenceHash,
            address(0)
        );
    }

    function finalizeSuccess(
        bytes32 operationKey,
        uint64 fence,
        bytes32 receiptHash,
        bytes calldata signature
    ) external onlyGateway {
        if (receiptHash == bytes32(0)) revert ZeroValue();
        Reservation storage reservation = _requireCurrentOwnerAndFence(operationKey, fence);
        _requireLiveLease(operationKey, reservation.leaseExpiresAt);

        bytes32 digest = _executionReceiptSigningDigest(operationKey, fence, receiptHash, reservation);
        address signer = _recoverSigner(digest, signature);
        if (signer == address(0)) revert InvalidReceiptSignature();
        if (!authorizedFepSigners[signer]) revert UnauthorizedFepSigner(signer);

        reservation.state = ReservationState.SUCCEEDED;
        reservation.terminalHash = receiptHash;
        reservation.receiptSigner = signer;
        emit OperationFinalized(
            operationKey,
            ReservationState.SUCCEEDED,
            fence,
            receiptHash,
            signer
        );
    }

    function finalizeFailure(
        bytes32 operationKey,
        uint64 fence,
        bytes32 reasonHash
    ) external onlyGateway {
        if (reasonHash == bytes32(0)) revert ZeroValue();
        Reservation storage reservation = _requireCurrentOwnerAndFence(operationKey, fence);
        _requireLiveLease(operationKey, reservation.leaseExpiresAt);
        reservation.state = ReservationState.FAILED;
        reservation.terminalHash = reasonHash;
        emit OperationFinalized(
            operationKey,
            ReservationState.FAILED,
            fence,
            reasonHash,
            address(0)
        );
    }

    function getReservation(bytes32 operationKey) external view returns (Reservation memory) {
        return _reservations[operationKey];
    }

    /// @notice Returns the domain-bound payload that the FEP signs with
    ///         personal_sign / ethers.signMessage(arrayify(payloadHash)).
    function executionReceiptPayloadHash(
        bytes32 operationKey,
        uint64 fence,
        bytes32 receiptHash
    ) public view returns (bytes32) {
        Reservation storage reservation = _reservations[operationKey];
        if (reservation.state == ReservationState.NONE) {
            revert OperationNotReserved(operationKey, ReservationState.NONE);
        }
        return _executionReceiptPayloadHash(operationKey, fence, receiptHash, reservation);
    }

    /// @notice Returns the exact EIP-191 digest recovered by finalizeSuccess.
    function executionReceiptSigningDigest(
        bytes32 operationKey,
        uint64 fence,
        bytes32 receiptHash
    ) external view returns (bytes32) {
        Reservation storage reservation = _reservations[operationKey];
        if (reservation.state == ReservationState.NONE) {
            revert OperationNotReserved(operationKey, ReservationState.NONE);
        }
        return _executionReceiptSigningDigest(operationKey, fence, receiptHash, reservation);
    }

    function _requireReserved(
        bytes32 operationKey
    ) private view returns (Reservation storage reservation) {
        reservation = _reservations[operationKey];
        if (reservation.state != ReservationState.RESERVED) {
            revert OperationNotReserved(operationKey, reservation.state);
        }
    }

    function _requireCurrentOwnerAndFence(
        bytes32 operationKey,
        uint64 fence
    ) private view returns (Reservation storage reservation) {
        reservation = _requireReserved(operationKey);
        if (reservation.owner != msg.sender) {
            revert NotReservationOwner(reservation.owner, msg.sender);
        }
        if (reservation.fence != fence) {
            revert StaleFence(reservation.fence, fence);
        }
    }

    function _requireLiveLease(bytes32 operationKey, uint64 leaseExpiresAt) private view {
        if (block.timestamp >= leaseExpiresAt) {
            revert LeaseExpired(operationKey, leaseExpiresAt);
        }
    }

    function _validateLease(uint64 leaseSeconds) private pure {
        if (leaseSeconds < MIN_LEASE_SECONDS || leaseSeconds > MAX_LEASE_SECONDS) {
            revert InvalidLease(leaseSeconds);
        }
    }

    function _executionReceiptPayloadHash(
        bytes32 operationKey,
        uint64 fence,
        bytes32 receiptHash,
        Reservation storage reservation
    ) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                EXECUTION_RECEIPT_TYPEHASH,
                block.chainid,
                address(this),
                operationKey,
                reservation.requestHash,
                reservation.scope,
                fence,
                reservation.policyRoot,
                reservation.reservationBlock,
                receiptHash
            )
        );
    }

    function _executionReceiptSigningDigest(
        bytes32 operationKey,
        uint64 fence,
        bytes32 receiptHash,
        Reservation storage reservation
    ) private view returns (bytes32) {
        bytes32 payloadHash = _executionReceiptPayloadHash(
            operationKey,
            fence,
            receiptHash,
            reservation
        );
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", payloadHash));
    }

    function _recoverSigner(
        bytes32 digest,
        bytes calldata signature
    ) private pure returns (address signer) {
        if (signature.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (uint256(s) > _SECP256K1N_HALF || (v != 27 && v != 28)) {
            return address(0);
        }
        signer = ecrecover(digest, v, r, s);
    }

    function _checkedTimestamp(uint256 value) private pure returns (uint64) {
        if (value > type(uint64).max) revert ZeroValue();
        return uint64(value);
    }

    function _checkedBlockNumber(uint256 value) private pure returns (uint64) {
        if (value > type(uint64).max) revert ZeroValue();
        return uint64(value);
    }
}
