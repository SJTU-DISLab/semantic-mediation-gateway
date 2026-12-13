from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from intent_gateway.backends import MemoryBackend
from intent_gateway.centralized import CentralizedManager
from intent_gateway.crypto import EthereumSigner
from intent_gateway.durable import SQLiteDurableStore
from intent_gateway.intent import RuleIntentRecognizer
from intent_gateway.models import COMMAND_EXECUTION, SERVICE_ACCESS, ServicePolicy
from intent_gateway.policy import DeviceProfile, SafeSetPolicyEngine
from intent_gateway.protocol import IntentAssessment
from test_verifiable_protocol import MutableClock, context, envelope


def manager(path, *, backend=None, recognizer=None, hook=None):
    clock = MutableClock()
    policy = SafeSetPolicyEngine(
        {"device-a": DeviceProfile(3, frozenset({"plc-command"}))},
        {"plc-command": ServicePolicy("plc-command", 3, frozenset({COMMAND_EXECUTION}), 1)},
        trusted_issuers=frozenset({"prototype-ca"}),
    )
    return CentralizedManager(recognizer or RuleIntentRecognizer(), policy,
                              SQLiteDurableStore(path, clock=clock), backend or MemoryBackend(),
                              EthereumSigner("0x" + "33" * 32), clock=clock, fault_hook=hook)


def test_restart_returns_verified_response_without_reexecution(tmp_path):
    first = manager(tmp_path / "journal.sqlite")
    result = first.execute(context(MutableClock()), envelope())
    assert result["executed"] and result["receipt"]["chain_id"] == 0
    first.store.close()
    second = manager(tmp_path / "journal.sqlite")
    replay = second.execute(context(MutableClock()), envelope())
    assert replay["executed"] and replay["backend_response_hex"] == result["backend_response_hex"]
    assert second.backend.execution_count(envelope().operation_key()) == 0
    conflicting = second.execute(context(MutableClock()), envelope(value=99))
    assert not conflicting["executed"] and conflicting["reason"] == "operation_key_conflict"
    second.store.close()


def test_concurrent_duplicate_requests_have_one_backend_effect(tmp_path):
    service = manager(tmp_path / "journal.sqlite")
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: service.execute(context(MutableClock()), envelope()), range(32)))
    assert any(row["executed"] for row in results)
    assert service.backend.execution_count(envelope().operation_key()) == 1
    service.store.close()


def test_pending_admission_after_crash_is_not_resent(tmp_path):
    def crash(*_):
        raise RuntimeError("injected crash")
    first = manager(tmp_path / "journal.sqlite", hook=crash)
    with pytest.raises(RuntimeError, match="injected crash"):
        first.execute(context(MutableClock()), envelope())
    first.store.close()
    recovered = manager(tmp_path / "journal.sqlite")
    result = recovered.execute(context(MutableClock()), envelope())
    assert not result["executed"] and result["reason"] == "operation_uncertain"
    assert recovered.backend.execution_count(envelope().operation_key()) == 0
    recovered.store.close()


def test_uncertain_backend_failure_cannot_be_retried(tmp_path):
    class LostAck(MemoryBackend):
        def execute(self, item):
            super().execute(item)
            raise OSError("response lost")
    service = manager(tmp_path / "journal.sqlite", backend=LostAck())
    for _ in range(2):
        assert not service.execute(context(MutableClock()), envelope())["executed"]
    assert service.backend.execution_count(envelope().operation_key()) == 1
    service.store.close()


@pytest.mark.parametrize("candidates", [(), (COMMAND_EXECUTION, SERVICE_ACCESS)])
def test_uncertain_semantics_cannot_cross_admission(tmp_path, candidates):
    class Recognizer:
        def assess(self, _):
            return IntentAssessment(candidates, {label: .5 for label in candidates}, 0, "test", "test", "test")
    service = manager(tmp_path / "journal.sqlite", recognizer=Recognizer())
    result = service.execute(context(MutableClock()), envelope())
    assert not result["allowed"] and not result["executed"]
    assert service.store.get_admission(envelope().operation_key()) is None
    service.store.close()


def test_identity_denial_and_stored_response_tampering_are_rejected(tmp_path):
    service = manager(tmp_path / "journal.sqlite")
    auth = context(MutableClock())
    assert not service.execute(replace(auth, principal="attacker"), envelope())["executed"]
    assert service.store.get_admission(envelope().operation_key()) is None
    assert service.execute(auth, envelope())["executed"]
    service.store._connection.execute("UPDATE backend_responses SET response_hex=?", (b"altered".hex(),))
    assert service.execute(auth, envelope())["reason"] == "invalid_stored_receipt"
    assert service.backend.execution_count(envelope().operation_key()) == 1
    service.store.close()
