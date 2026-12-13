from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

import pytest

import scripts.run_cloud_faults_master as faults


def test_remote_retries_only_ssh_transport_failure(monkeypatch):
    outcomes = iter(
        (
            subprocess.CompletedProcess([], 255, "", ""),
            subprocess.CompletedProcess([], 0, "ready\n", ""),
        )
    )
    calls = []

    def fake_run(command, **_kwargs):
        calls.append(command)
        return next(outcomes)

    monkeypatch.setattr(faults, "run", fake_run)
    monkeypatch.setattr(faults.time, "sleep", lambda _seconds: None)
    runner = faults.FaultRunner.__new__(faults.FaultRunner)
    runner.args = SimpleNamespace(relay_key="relay-key")

    assert runner.remote("private-node", "true") == "ready"
    assert len(calls) == 2


def test_restart_separates_stop_from_digest_bound_launch(monkeypatch):
    runner = faults.FaultRunner.__new__(faults.FaultRunner)
    runner.sequence = 0
    runner.args = SimpleNamespace(counter_epoch=7)
    commands: list[str] = []

    def fake_remote(_host, command, **_kwargs):
        commands.append(command)
        if "&& echo ready" in command:
            return "ready"
        return ""

    monkeypatch.setattr(runner, "remote", fake_remote)
    runner.restart("gateway-a", "private-node", "intent-gateway-a", "gateway-launch-command.sh", 8443)

    assert commands[0].startswith("docker rm -f intent-gateway-a")
    assert "launch-supervisor.sh" not in commands[0]
    assert "launch-supervisor.sh" in commands[1]
    assert "docker rm" not in commands[1]
    assert "fault-restart-e7-gateway-a" in commands[1]


def test_validator_recovery_requires_progress_and_four_matching_hashes(monkeypatch):
    runner = faults.FaultRunner.__new__(faults.FaultRunner)
    heights = iter(
        [101, 101, 101, 101, 102, 102, 102, 102, 103, 103, 103, 103]
    )
    monkeypatch.setattr(runner, "validator_height", lambda _index: next(heights))
    monkeypatch.setattr(
        runner,
        "validator_rpc",
        lambda _index, method, _params: {"hash": "0xabc"}
        if method == "eth_getBlockByNumber"
        else None,
    )
    monkeypatch.setattr(faults.time, "sleep", lambda _seconds: None)

    result = runner.wait_validator_recovery(100, timeout=1)

    assert result == {
        "baseline_height": 100,
        "common_height": 103,
        "minimum_progress_blocks": 3,
        "agreement": "4/4",
    }


def test_fault_counter_epoch_avoids_failed_attempt_key_reuse(monkeypatch, tmp_path):
    runner = faults.FaultRunner.__new__(faults.FaultRunner)
    runner.args = SimpleNamespace(
        counter_epoch=2,
        run_id="current-run",
        gateway=["gateway-a", "gateway-b"],
        race_evidence=None,
    )
    runner.output = tmp_path
    runner.trials = []
    seen: list[int] = []
    monkeypatch.setattr(runner, "snapshot", lambda: {"admissions": 0, "pending": 0, "forwarded": 0, "receipted": 0, "uncertain": 0, "backend_effects": 0})
    monkeypatch.setattr(
        runner,
        "client",
        lambda command, counter, _extra, **_kwargs: seen.append(counter)
        or {"passed": True, "response_violations": 0, "results": []},
    )

    result = runner.run_race()

    assert seen == [231_000_000_000]
    assert result["operation_count"] == 1000


def test_recovered_race_is_checksum_counter_and_effect_bound(tmp_path):
    import hashlib
    import json

    first = 131_000_000_000
    client = {
        "run_id": "current-run",
        "operations": 1000,
        "passed": True,
        "response_violations": 0,
        "results": [
            {
                "counter": counter,
                "operation_key": f"0x{counter:064x}",
                "executed_responses": 1,
            }
            for counter in range(first, first + 1000)
        ],
    }
    evidence = tmp_path / "client.json"
    evidence.write_text(json.dumps(client, sort_keys=True), encoding="utf-8")
    digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
    runner = faults.FaultRunner.__new__(faults.FaultRunner)
    runner.output = tmp_path
    runner.args = SimpleNamespace(
        run_id="current-run",
        race_evidence=str(evidence),
        race_evidence_sha256=digest,
        race_validation_sha256="1" * 64,
        race_source_attempt="formal-faults-v1-0123456789ab",
        race_source_bundle_sha256="2" * 64,
        race_counter_epoch=1,
        race_admissions=1000,
        race_backend_effects=1000,
    )

    result = runner.recover_race()

    assert result["passed"] is True
    assert result["observed_delta"] == {"admissions": 1000, "backend_effects": 1000}
    assert result["client_evidence_sha256"] == digest


def test_request_outer_timeout_exceeds_protocol_deadline(monkeypatch):
    runner = faults.FaultRunner.__new__(faults.FaultRunner)
    calls = []
    monkeypatch.setattr(
        runner,
        "client",
        lambda command, counter, extra, **kwargs: calls.append(
            (command, counter, extra, kwargs)
        )
        or {},
    )

    runner.request(42, "gateway-a")

    assert calls[0][3]["timeout"] == 150


def test_remote_client_retries_transient_helper_exit(monkeypatch, tmp_path):
    runner = faults.FaultRunner.__new__(faults.FaultRunner)
    runner.args = SimpleNamespace(run_id="current-run")
    attempts = []

    def fake_remote(_host, command, **_kwargs):
        attempts.append(command)
        if command.startswith("cat "):
            return '{"present": true}'
        if len(attempts) < 3:
            raise faults.FaultRunError("transient helper exit")
        return ""

    monkeypatch.setattr(runner, "remote", fake_remote)
    monkeypatch.setattr(faults.time, "sleep", lambda _seconds: None)

    result = runner.remote_client(
        "private-node",
        "reservation",
        42,
        [],
        name="reservation-42",
    )

    assert result == {"present": True}
    assert len(attempts) == 4


def test_trial_persists_atomic_partial_evidence(tmp_path, monkeypatch):
    runner = faults.FaultRunner.__new__(faults.FaultRunner)
    runner.args = SimpleNamespace(run_id="current-run", counter_epoch=9)
    runner.output = tmp_path
    runner.trials = []
    monkeypatch.setattr(runner, "describe", lambda _counter: {"operation_key": "0xabc"})
    snapshots = iter(
        (
            {"admissions": 4, "backend_effects": 4},
            {"admissions": 5, "backend_effects": 5},
        )
    )
    monkeypatch.setattr(runner, "snapshot", lambda: next(snapshots))

    runner.trial("case", 0, 42, 1, 1, lambda _operation_key: {"ok": True})

    progress = json.loads((tmp_path / "fault-progress.json").read_text(encoding="utf-8"))
    partial = json.loads((tmp_path / "fault-trials.partial.json").read_text(encoding="utf-8"))
    assert progress["completed_trials"] == 1
    assert progress["passed_trials"] == 1
    assert partial["trials"][0]["operation_key"] == "0xabc"
    assert not (tmp_path / "fault-progress.json.tmp").exists()


def test_trial_persists_failure_then_stops_early(tmp_path, monkeypatch):
    runner = faults.FaultRunner.__new__(faults.FaultRunner)
    runner.args = SimpleNamespace(run_id="current-run", counter_epoch=9)
    runner.output = tmp_path
    runner.trials = []
    monkeypatch.setattr(runner, "describe", lambda _counter: {"operation_key": "0xdef"})
    snapshots = iter(
        (
            {"admissions": 4, "backend_effects": 4},
            {"admissions": 4, "backend_effects": 4},
        )
    )
    monkeypatch.setattr(runner, "snapshot", lambda: next(snapshots))

    with pytest.raises(faults.FaultRunError, match="fault acceptance gate failed"):
        runner.trial("case", 3, 42, 1, 1, lambda _operation_key: {"ok": False})

    partial = json.loads((tmp_path / "fault-trials.partial.json").read_text(encoding="utf-8"))
    assert partial["completed_trials"] == 1
    assert partial["passed_trials"] == 0
    assert partial["trials"][0]["passed"] is False
