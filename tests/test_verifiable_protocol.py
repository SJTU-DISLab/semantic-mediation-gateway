from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from intent_gateway.auditor import Auditor
from intent_gateway.backends import MemoryBackend
from intent_gateway.crypto import EthereumSigner
from intent_gateway.durable import AdmissionConflict, SQLiteDurableStore, StaleFence
from intent_gateway.fep import FencingExecutionProxy, InjectedCrash, InvalidCapability
from intent_gateway.finality import FinalizedReservationSnapshot
from intent_gateway.gateway import Gateway
from intent_gateway.intent import RuleIntentRecognizer
from intent_gateway.models import COMMAND_EXECUTION, ServicePolicy
from intent_gateway.policy import DeviceProfile, SafeSetPolicyEngine, verify_policy_proof
from intent_gateway.protocol import (
    AuthenticatedContext,
    Capability,
    IntentAssessment,
    OperationEnvelope,
    ReservationState,
    identifier_hash,
)
from intent_gateway.reservation import InMemoryReservationLedger, ReservationUnavailable
from intent_gateway.transport import FEPTransportError


class MutableClock:
    def __init__(self, value: float = 100.0):
        self.value = value

    def __call__(self) -> float:
        return self.value


def test_response_persists_across_fep_restart_and_gateway_replay(tmp_path):
    from intent_gateway.protocol import sha256_hex
    from intent_gateway.fep import FEPError
    clock=MutableClock()
    gateway_a,gateway_b,fep,ledger,backend,policy=build_system(clock)
    fep.store.close()
    fep.store=SQLiteDurableStore(tmp_path/'fep.sqlite',clock=clock)
    item=envelope()
    result=gateway_a.execute(context(clock),item)
    assert result.executed and result.backend_response is not None
    assert sha256_hex(result.backend_response)==result.receipt.response_hash
    fep.store.close()
    fep.store=SQLiteDurableStore(tmp_path/'fep.sqlite',clock=clock)
    replay=gateway_b.execute(context(clock),item)
    assert replay.reason=='already_finalized'
    assert replay.backend_response==result.backend_response
    with pytest.raises(AdmissionConflict):
        fep.store.save_receipt(result.receipt,response=b'altered')
    assert fep.store.get_response(item.operation_key())==result.backend_response
    with pytest.raises(InvalidCapability):
        fep.get_response(replace(item,payload={'address':10,'value':8}),result.receipt)
    # Corruption is rejected rather than returning a payload outside the signed receipt.
    fep.store._connection.execute('UPDATE backend_responses SET response_hex=?',(b'corrupted'.hex(),))
    with pytest.raises(FEPError):
        fep.get_response(item,result.receipt)
    fep.store.close()


@pytest.mark.parametrize('remote_dispatch',[False,True])
def test_payload_lookup_failure_cannot_finalize_execution_as_failure(monkeypatch,remote_dispatch):
    clock=MutableClock()
    gateway,_,fep,ledger,backend,_=build_system(clock)
    if remote_dispatch:
        import ssl
        from types import SimpleNamespace
        from intent_gateway.transport import RemoteFEPClient, MTLSFEPServer
        client=RemoteFEPClient('unused',0,ssl.create_default_context())
        monkeypatch.setattr(client,'_request',lambda request:MTLSFEPServer._dispatch(SimpleNamespace(fep=fep),request))
        gateway.fep=client
    original=fep.get_response
    def fail_lookup(*args):
        raise InvalidCapability('simulated response lookup mismatch')
    monkeypatch.setattr(fep,'get_response',fail_lookup)
    item=envelope()
    result=gateway.execute(context(clock),item)
    assert result.reason.startswith('fep_transport_unknown:')
    assert ledger.get(item.operation_key()).state==ReservationState.RESERVED
    assert fep.store.get_admission(item.operation_key()).receipt is not None
    monkeypatch.setattr(fep,'get_response',original)
    recovered=gateway.execute(context(clock),item)
    assert recovered.reason=='finalized_success'
    assert recovered.backend_response is not None
    assert backend.execution_count(item.operation_key())==1


def context(clock: MutableClock, principal: str = "device-a") -> AuthenticatedContext:
    return AuthenticatedContext(
        principal=principal,
        certificate_fingerprint="0x" + "ab" * 32,
        channel="mtls",
        issuer="prototype-ca",
        not_before=1.0,
        not_after=clock.value + 10_000,
    )


def envelope(counter: int = 1, *, resource: str = "plc/line-a/register-10", value: int = 7) -> OperationEnvelope:
    return OperationEnvelope(
        principal_hash=identifier_hash("device-a"),
        device_epoch=1,
        monotonic_counter=counter,
        protocol="modbus/tcp",
        service_scope="plc-command",
        resource_scope=resource,
        function="FC06",
        payload={"address": 10, "value": value},
        trace_id=f"trace-{counter}",
    )


def build_system(clock: MutableClock, *, fault_hook=None):
    gateway_a_signer = EthereumSigner("0x" + "11" * 32)
    gateway_b_signer = EthereumSigner("0x" + "22" * 32)
    fep_signer = EthereumSigner("0x" + "33" * 32)
    ledger = InMemoryReservationLedger(
        trusted_fep_addresses=frozenset([fep_signer.address]),
        clock=clock,
    )
    backend = MemoryBackend()
    fep_store = SQLiteDurableStore(clock=clock)
    fep = FencingExecutionProxy(
        fep_store,
        fep_signer,
        {"modbus": backend},
        trusted_gateway_addresses=frozenset([gateway_a_signer.address, gateway_b_signer.address]),
        reservations=ledger,
        clock=clock,
        fault_hook=fault_hook,
    )
    service_policy = ServicePolicy(
        service_id="plc-command",
        required_trust_level=3,
        allowed_intents=frozenset([COMMAND_EXECUTION]),
        policy_version=1,
    )
    policy = SafeSetPolicyEngine(
        {"device-a": DeviceProfile(level=3, services=frozenset(["plc-command"]))},
        {"plc-command": service_policy},
        trusted_issuers=frozenset(["prototype-ca"]),
    )
    recognizer = RuleIntentRecognizer()
    gateway_a = Gateway(
        "gateway-a",
        gateway_a_signer,
        recognizer,
        policy,
        ledger,
        fep,
        SQLiteDurableStore(clock=clock),
        clock=clock,
        lease_s=10,
    )
    gateway_b = Gateway(
        "gateway-b",
        gateway_b_signer,
        recognizer,
        policy,
        ledger,
        fep,
        SQLiteDurableStore(clock=clock),
        clock=clock,
        lease_s=10,
    )
    return gateway_a, gateway_b, fep, ledger, backend, policy


def signed_capability(signer, reservation, item, policy_root, expires_at):
    capability = Capability(
        operation_key=item.operation_key(),
        request_hash=item.request_hash(),
        scope=item.execution_scope,
        fence=reservation.fence,
        policy_root=policy_root,
        expires_at=expires_at,
        reservation_block=reservation.block_number,
        owner=reservation.owner,
        gateway_address=signer.address,
    )
    return capability.with_signature(signer.sign_payload(capability))


def test_operation_key_is_independent_of_request_semantics_and_policy():
    first = envelope(value=7)
    changed_payload = envelope(value=99)
    changed_protocol = replace(first, protocol="mqtt", function="PUBLISH", payload={"topic": "maintenance/a/command"})

    assert first.operation_key() == changed_payload.operation_key() == changed_protocol.operation_key()
    assert first.request_hash() != changed_payload.request_hash()
    assert first.request_hash() != changed_protocol.request_hash()
    assert first.operation_key() != envelope(counter=2).operation_key()


def test_ethereum_signatures_bind_every_field():
    signer = EthereumSigner("0x" + "44" * 32)
    item = envelope()
    payload = item.request_payload()
    signature = signer.sign_payload(payload)

    assert signer.verify_payload(payload, signature, signer.address)
    assert not signer.verify_payload({**payload, "function": "FC05"}, signature, signer.address)


def test_safe_set_policy_and_merkle_proof():
    clock = MutableClock()
    _, _, _, _, _, policy = build_system(clock)
    item = envelope()
    allowed = IntentAssessment(
        candidates=(COMMAND_EXECUTION,),
        scores={COMMAND_EXECUTION: 0.99},
        ood_score=0.0,
        model_version="test",
        calibration_version="test",
        source="test",
    )
    ambiguous = replace(
        allowed,
        candidates=(COMMAND_EXECUTION, "SERVICE_ACCESS"),
        scores={COMMAND_EXECUTION: 0.6, "SERVICE_ACCESS": 0.4},
    )

    decision = policy.evaluate_set(item, allowed, context(clock), True, now=clock.value)
    rejected = policy.evaluate_set(item, ambiguous, context(clock), True, now=clock.value)
    leaf = policy.policy_leaf("plc-command", COMMAND_EXECUTION)
    proof = policy.policy_proof("plc-command", COMMAND_EXECUTION)

    assert decision.allowed
    assert not rejected.allowed and rejected.reason == "ambiguous_high_risk_intent"
    assert verify_policy_proof(leaf, proof, policy.policy_root)


def test_end_to_end_receipt_is_durable_signed_and_auditable():
    clock = MutableClock()
    gateway_a, gateway_b, fep, ledger, backend, policy = build_system(clock)
    item = envelope()

    first = gateway_a.execute(context(clock), item)
    duplicate = gateway_b.execute(context(clock), item)
    auditor = Auditor(
        ledger,
        frozenset([gateway_a.address, gateway_b.address]),
        fep.address,
        policy=policy,
        clock=clock,
    )

    assert first.allowed and first.executed and first.reason == "finalized_success"
    assert first.capability is not None and first.capability.scope == item.resource_scope
    assert first.reservation is not None and first.reservation.state == ReservationState.FINALIZED_SUCCESS
    assert first.receipt is not None
    assert first.receipt.receipt_hash == first.receipt.computed_receipt_hash()
    assert EthereumSigner.verify_bytes(
        first.receipt.contract_payload_hash(), first.receipt.signature, fep.address
    )
    tampered_receipt = replace(first.receipt, response_hash="0x" + "ff" * 32)
    assert tampered_receipt.receipt_hash != tampered_receipt.computed_receipt_hash()
    tampered_reservation = replace(first.reservation, receipt=tampered_receipt)
    ledger._reservations[item.operation_key()] = tampered_reservation
    assert "receipt_content_hash_mismatch" in auditor.verify_success(item.operation_key()).reasons
    ledger._reservations[item.operation_key()] = first.reservation
    assert duplicate.allowed and duplicate.reason == "already_finalized"
    assert backend.execution_count(item.operation_key()) == 1
    assert fep.store.get_admission(item.operation_key()).state.value == "RECEIPTED"
    assert auditor.verify_success(item.operation_key()).valid
    assert auditor.verify_decision(first.decision_certificate, item).valid


def test_fep_rejects_non_quorum_or_stale_finality_snapshot():
    clock = MutableClock()
    gateway, _, fep, ledger, backend, policy = build_system(clock)
    item = envelope()
    reservation = ledger.reserve(
        item.operation_key(),
        item.request_hash(),
        gateway.gateway_id,
        5,
        scope=item.execution_scope,
        policy_root=policy.policy_root,
    )
    capability = signed_capability(gateway.signer, reservation, item, policy.policy_root, clock.value + 4)

    class StaleReader:
        def get_snapshot(self, operation_key: str) -> FinalizedReservationSnapshot:
            assert operation_key == item.operation_key()
            return FinalizedReservationSnapshot(
                chain_id=1337,
                contract_address="0x" + "12" * 20,
                finalized_block_number=reservation.block_number,
                finalized_block_hash="0x" + "34" * 32,
                operation_key=operation_key,
                request_hash=reservation.request_hash,
                scope=reservation.scope,
                owner=reservation.owner,
                fence=reservation.fence + 1,
                policy_root=reservation.policy_root,
                lease_expires_at=reservation.lease_expires_at,
                reservation_block=reservation.block_number,
                state=ReservationState.RESERVED,
                agreeing_readers=("validator-1", "validator-2", "validator-3"),
            )

    fep.finality_reader = StaleReader()
    with pytest.raises(InvalidCapability, match="current reservation"):
        fep.execute(capability, item)
    assert backend.execution_count() == 0


def test_auditor_rejects_trusted_gateway_with_tampered_root_or_proof():
    clock = MutableClock()
    gateway, _, fep, ledger, _, policy = build_system(clock)
    item = envelope()
    result = gateway.execute(context(clock), item)
    auditor = Auditor(ledger, frozenset([gateway.address]), fep.address, policy=policy, clock=clock)

    bad_proof = replace(result.decision_certificate, policy_proof=("proof:forged:R:0x" + "00" * 32,), signature="")
    bad_proof = bad_proof.with_signature(gateway.signer.sign_payload(bad_proof))
    bad_root = replace(result.decision_certificate, policy_root="0x" + "ff" * 32, signature="")
    bad_root = bad_root.with_signature(gateway.signer.sign_payload(bad_root))

    assert "invalid_policy_proof" in auditor.verify_decision(bad_proof, item).reasons
    assert "untrusted_policy_root" in auditor.verify_decision(bad_root, item).reasons


def test_concurrent_duplicate_race_has_one_backend_admission():
    clock = MutableClock()
    gateway_a, gateway_b, _, _, backend, _ = build_system(clock)
    item = envelope()

    def invoke(index: int):
        gateway = gateway_a if index % 2 == 0 else gateway_b
        return gateway.execute(context(clock), item)

    with ThreadPoolExecutor(max_workers=32) as executor:
        results = list(executor.map(invoke, range(1000)))

    assert backend.execution_count(item.operation_key()) == 1
    assert any(result.reason == "finalized_success" for result in results)
    assert all(result.reason in {"finalized_success", "already_finalized", "reservation_busy"} for result in results)


def test_scope_fence_is_global_and_other_scope_is_independent():
    clock = MutableClock()
    ledger = InMemoryReservationLedger(clock=clock)
    first = ledger.reserve("op-1", "hash-1", "gateway-a", 5, scope="plc/a", policy_root="root")
    clock.value += 6
    takeover = ledger.takeover("op-1", "hash-1", "gateway-b", 5)
    second = ledger.reserve("op-2", "hash-2", "gateway-a", 5, scope="plc/a", policy_root="root")
    independent = ledger.reserve("op-3", "hash-3", "gateway-a", 5, scope="plc/b", policy_root="root")
    store = SQLiteDurableStore(clock=clock)

    admitted = store.admit("op-2", "hash-2", "plc/a", second.fence)

    assert first.fence == 1
    assert takeover.fence == 2
    assert second.fence == 3 and admitted.inserted
    assert independent.fence == 1
    with pytest.raises(StaleFence):
        store.admit("op-old", "hash-old", "plc/a", takeover.fence)


def test_expired_stale_and_policy_mismatched_capabilities_never_forward():
    clock = MutableClock()
    gateway_a, gateway_b, fep, ledger, backend, policy = build_system(clock)
    item = envelope()
    reservation = ledger.reserve(
        item.operation_key(),
        item.request_hash(),
        gateway_a.gateway_id,
        5,
        scope=item.execution_scope,
        policy_root=policy.policy_root,
    )
    expired = signed_capability(gateway_a.signer, reservation, item, policy.policy_root, clock.value)
    with pytest.raises(InvalidCapability, match="expired"):
        fep.execute(expired, item)

    clock.value += 6
    current = ledger.takeover(item.operation_key(), item.request_hash(), gateway_b.gateway_id, 5)
    stale = signed_capability(gateway_a.signer, reservation, item, policy.policy_root, clock.value + 4)
    with pytest.raises(InvalidCapability, match="current reservation"):
        fep.execute(stale, item)

    wrong_root = signed_capability(gateway_b.signer, current, item, "0x" + "ff" * 32, clock.value + 4)
    with pytest.raises(InvalidCapability, match="policy root"):
        fep.execute(wrong_root, item)
    assert backend.execution_count() == 0


def test_recovery_marks_post_backend_crash_uncertain_without_replay():
    clock = MutableClock()

    def crash(stage: str, _operation_key: str):
        if stage == "after_backend":
            raise InjectedCrash()

    gateway_a, gateway_b, fep, ledger, backend, _ = build_system(clock, fault_hook=crash)
    item = envelope()

    with pytest.raises(InjectedCrash):
        gateway_a.execute(context(clock), item)
    assert backend.execution_count(item.operation_key()) == 1
    assert fep.recover_uncertain() == (item.operation_key(),)
    fep.fault_hook = None

    replay = gateway_b.execute(context(clock), item)

    assert not replay.allowed and replay.reason == "operation_uncertain"
    assert backend.execution_count(item.operation_key()) == 1
    assert ledger.get(item.operation_key()).state == ReservationState.UNCERTAIN


def test_pre_admission_crash_leaves_no_durable_admission_or_side_effect():
    clock = MutableClock()

    def crash(stage: str, _operation_key: str):
        if stage == "before_admit":
            raise InjectedCrash()

    gateway, _, fep, _, backend, _ = build_system(clock, fault_hook=crash)
    item = envelope()

    with pytest.raises(InjectedCrash):
        gateway.execute(context(clock), item)

    assert fep.store.get_admission(item.operation_key()) is None
    assert backend.execution_count(item.operation_key()) == 0


def test_fep_transport_loss_does_not_finalize_failure():
    clock = MutableClock()
    gateway, _, _, ledger, backend, _ = build_system(clock)
    item = envelope()

    class LostAcknowledgement:
        def execute(self, _capability, _envelope):
            raise FEPTransportError("connection closed after an unknown remote boundary")

    gateway.fep = LostAcknowledgement()
    result = gateway.execute(context(clock), item)

    assert not result.allowed
    assert result.reason.startswith("fep_transport_unknown:")
    assert ledger.get(item.operation_key()).state == ReservationState.RESERVED
    assert backend.execution_count() == 0


def test_ack_loss_retry_reuses_reservation_and_recovers_durable_receipt():
    clock = MutableClock()
    gateway, _, fep, ledger, backend, _ = build_system(clock)
    item = envelope()

    class ExecuteThenLoseAcknowledgement:
        def execute(self, capability, request):
            fep.execute(capability, request)
            raise FEPTransportError("receipt acknowledgement was lost")

    gateway.fep = ExecuteThenLoseAcknowledgement()
    first = gateway.execute(context(clock), item)
    gateway.fep = fep
    retried = gateway.execute(context(clock), item)

    assert first.reason.startswith("fep_transport_unknown:")
    assert retried.allowed and retried.executed
    assert retried.reason == "finalized_success"
    assert ledger.get(item.operation_key()).state == ReservationState.FINALIZED_SUCCESS
    assert backend.execution_count(item.operation_key()) == 1


def test_ledger_unavailable_and_ood_fail_closed():
    clock = MutableClock()
    gateway, _, _, ledger, backend, _ = build_system(clock)
    ledger.set_available(False)

    unavailable = gateway.execute(context(clock), envelope())
    unknown_envelope = replace(envelope(counter=2), protocol="mqtt", function="PUBLISH", resource_scope="unknown/a")
    unknown = gateway.execute(context(clock), unknown_envelope)

    assert not unavailable.allowed and unavailable.reason == "reservation_unavailable_fail_closed"
    assert not unknown.allowed and unknown.reason == "unknown_or_ood_intent"
    assert backend.execution_count() == 0


def test_sqlite_admission_is_atomic_under_thread_contention():
    store = SQLiteDurableStore()

    def admit(_index: int):
        return store.admit("op", "hash", "scope", 1).inserted

    with ThreadPoolExecutor(max_workers=32) as executor:
        inserted = list(executor.map(admit, range(200)))

    assert sum(inserted) == 1
    with pytest.raises(AdmissionConflict):
        store.admit("op", "different", "scope", 1)
