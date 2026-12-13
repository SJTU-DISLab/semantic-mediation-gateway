from __future__ import annotations

import subprocess
import signal
from pathlib import Path
from typing import Any

from intent_gateway.cloud_experiment import CloudExperiment, CloudExperimentError


def test_ssh_timeout_is_classified_as_transport_failure(monkeypatch, tmp_path):
    experiment = CloudExperiment(tmp_path, "test-run", region="cn-hangzhou")

    def timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(
            ["ssh"], 12, output=b"partial output", stderr=b"partial error"
        )

    monkeypatch.setattr(subprocess, "run", timeout)

    result = experiment._ssh(
        "127.0.0.1", tmp_path / "key", "true", timeout_s=12
    )

    assert result["exit_code"] == 255
    assert result["stdout"] == "partial output"
    assert "partial error" in result["stderr"]
    assert "timed out after 12 seconds" in result["stderr"]


class AuditClient:
    def call(self, _product: str, operation: str, parameters: dict[str, Any]) -> dict[str, Any]:
        empty = {
            "DescribeInstances": {"Instances": {"Instance": []}},
            "DescribeDisks": {"Disks": {"Disk": []}},
            "DescribeVpcs": {"Vpcs": {"Vpc": []}},
            "DescribeVSwitches": {"VSwitches": {"VSwitch": []}},
            "DescribeSecurityGroups": {"SecurityGroups": {"SecurityGroup": []}},
            "DescribeEipAddresses": {"EipAddresses": {"EipAddress": []}},
        }
        if operation == "DescribeKeyPairs":
            assert parameters["PageSize"] == 50
            return {
                "KeyPairs": {
                    "KeyPair": [
                        {"KeyPairName": "igw-old-run-ssh"},
                        {"KeyPairName": "unrelated-personal-key"},
                    ]
                }
            }
        return empty[operation]


class EmptyAuditClient:
    def __init__(self):
        self.operations: list[str] = []

    def call(self, _product: str, operation: str, _parameters: dict[str, Any]) -> dict[str, Any]:
        self.operations.append(operation)
        empty = {
            "DescribeInstances": {"Instances": {"Instance": []}},
            "DescribeDisks": {"Disks": {"Disk": []}},
            "DescribeVpcs": {"Vpcs": {"Vpc": []}},
            "DescribeVSwitches": {"VSwitches": {"VSwitch": []}},
            "DescribeSecurityGroups": {"SecurityGroups": {"SecurityGroup": []}},
            "DescribeEipAddresses": {"EipAddresses": {"EipAddress": []}},
            "DescribeKeyPairs": {"KeyPairs": {"KeyPair": []}},
        }
        return empty[operation]


class SecurityGroupCleanupClient:
    def __init__(self):
        self.groups = {
            "sg-validator",
            "sg-gateway",
            "sg-service",
            "sg-load",
        }
        self.revoked: list[tuple[str, str, str]] = []
        self.deleted: list[str] = []

    def call(self, _product: str, operation: str, parameters: dict[str, Any]) -> dict[str, Any]:
        empty = {
            "DescribeInstances": {"Instances": {"Instance": []}},
            "DescribeDisks": {"Disks": {"Disk": []}},
            "DescribeVpcs": {"Vpcs": {"Vpc": []}},
            "DescribeVSwitches": {"VSwitches": {"VSwitch": []}},
            "DescribeEipAddresses": {"EipAddresses": {"EipAddress": []}},
            "DescribeKeyPairs": {"KeyPairs": {"KeyPair": []}},
        }
        if operation == "DescribeSecurityGroups":
            return {
                "SecurityGroups": {
                    "SecurityGroup": [
                        {"SecurityGroupId": group_id}
                        for group_id in sorted(self.groups)
                    ]
                }
            }
        if operation == "RevokeSecurityGroup":
            self.revoked.append(
                (
                    str(parameters["SecurityGroupId"]),
                    str(parameters["PortRange"]),
                    str(parameters["SourceGroupId"]),
                )
            )
            if parameters["PortRange"] == "1502/1502":
                raise CloudExperimentError("InvalidSecurityGroupRule.RuleNotExist")
            return {}
        if operation == "DeleteSecurityGroup":
            assert len(self.revoked) == 12
            group_id = str(parameters["SecurityGroupId"])
            self.groups.remove(group_id)
            self.deleted.append(group_id)
            return {}
        return empty[operation]


def test_project_audit_includes_temporary_project_key_pairs(tmp_path: Path):
    experiment = CloudExperiment(
        tmp_path,
        "current-run",
        region="cn-hangzhou",
        client=AuditClient(),
    )
    report = experiment.audit(project_wide=True)
    assert report["resources"]["key_pairs"] == ["igw-old-run-ssh"]
    assert report["total"] == 1


def test_cleanup_is_idempotent_when_recorded_resources_are_already_absent(tmp_path: Path):
    client = EmptyAuditClient()
    experiment = CloudExperiment(
        tmp_path,
        "current-run",
        region="cn-hangzhou",
        client=client,
    )
    experiment.paths.ensure()
    experiment._save_state(
        {
            "project": "intent-gateway-paper",
            "run_id": "current-run",
            "status": "analyzed",
            "resources": {
                "instances": {"load": {"instance_id": "i-absent"}},
                "security_groups": {"load": "sg-absent"},
                "vswitch_id": "vsw-absent",
                "vpc_id": "vpc-absent",
                "key_pair_name": "igw-current-run-ssh",
                "eip": {"allocation_id": "eip-absent", "associated": False},
            },
        }
    )

    assert experiment.cleanup()["total"] == 0
    assert experiment.cleanup()["total"] == 0
    assert not any(
        operation.startswith("Delete") or operation.startswith("Release")
        for operation in client.operations
    )


def test_cleanup_revokes_cross_group_dependencies_before_deleting_groups(tmp_path: Path):
    client = SecurityGroupCleanupClient()
    experiment = CloudExperiment(
        tmp_path,
        "current-run",
        region="cn-hangzhou",
        client=client,
    )
    experiment.paths.ensure()
    experiment._save_state(
        {
            "project": "intent-gateway-paper",
            "run_id": "current-run",
            "status": "analyzed",
            "resources": {
                "instances": {},
                "security_groups": {
                    "validator": "sg-validator",
                    "gateway": "sg-gateway",
                    "service": "sg-service",
                    "load": "sg-load",
                },
            },
        }
    )

    assert experiment.cleanup()["total"] == 0
    assert len(client.revoked) == 12
    assert set(client.deleted) == {
        "sg-validator",
        "sg-gateway",
        "sg-service",
        "sg-load",
    }


def test_idempotent_ssh_read_renews_endpoint_after_timeout(tmp_path: Path, monkeypatch):
    experiment = CloudExperiment(
        tmp_path,
        "current-run",
        region="cn-hangzhou",
        client=EmptyAuditClient(),
    )
    outcomes: list[object] = [
        subprocess.TimeoutExpired(["ssh"], 60),
        {"exit_code": 0, "stdout": "ready\n", "stderr": ""},
    ]
    calls: list[tuple[str, int]] = []

    def fake_ssh(host, _key, _command, *, port, timeout_s):
        calls.append((host, port))
        outcome = outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(experiment, "_ssh", fake_ssh)
    monkeypatch.setattr(
        experiment,
        "_renew_management_endpoint",
        lambda _state: ("renewed-host", 10024),
    )
    monkeypatch.setattr("intent_gateway.cloud_experiment.time.sleep", lambda _seconds: None)

    result = experiment._ssh_idempotent_required(
        {}, "initial-host", 22, tmp_path / "key", "true"
    )

    assert result["stdout"] == "ready\n"
    assert calls == [("initial-host", 22), ("renewed-host", 10024)]


def test_retire_management_tunnel_uses_validated_listener_owner(tmp_path: Path, monkeypatch):
    experiment = CloudExperiment(
        tmp_path,
        "current-run",
        region="cn-hangzhou",
        client=EmptyAuditClient(),
    )
    experiment.paths.ensure()
    executable = tmp_path / "tmp" / "cloud" / "tools" / "ali-instance-cli.exe"
    executable.parent.mkdir(parents=True, exist_ok=True)
    executable.touch()
    pid_file = experiment.paths.runtime / "session-forward.pid"
    pid_file.write_text("99999\n", encoding="utf-8")
    port_states = iter((True, False, False))
    terminated: list[tuple[int, int]] = []
    monkeypatch.setattr(experiment, "_port_open", lambda _host, _port: next(port_states))
    monkeypatch.setattr(experiment, "_local_listening_pid", lambda _port: 4242)
    monkeypatch.setattr(
        experiment,
        "_windows_process_metadata",
        lambda _pid: {
            "ExecutablePath": str(executable),
            "CommandLine": (
                f"{executable} portforward -i i-load -r 443 -l 10024 "
                "--region cn-hangzhou"
            ),
        },
    )
    monkeypatch.setattr(
        "intent_gateway.cloud_experiment.os.kill",
        lambda pid, requested_signal: terminated.append((pid, requested_signal)),
    )

    experiment._retire_management_tunnel(
        {"resources": {"instances": {"load": {"instance_id": "i-load"}}}},
        10024,
        pid_file,
    )

    assert terminated == [(4242, signal.SIGTERM)]
    assert not pid_file.exists()


def test_retire_management_tunnel_rejects_unexpected_listener(tmp_path: Path, monkeypatch):
    experiment = CloudExperiment(
        tmp_path,
        "current-run",
        region="cn-hangzhou",
        client=EmptyAuditClient(),
    )
    experiment.paths.ensure()
    pid_file = experiment.paths.runtime / "session-forward.pid"
    monkeypatch.setattr(experiment, "_port_open", lambda _host, _port: True)
    monkeypatch.setattr(experiment, "_local_listening_pid", lambda _port: 4242)
    monkeypatch.setattr(
        experiment,
        "_windows_process_metadata",
        lambda _pid: {
            "ExecutablePath": "C:/Windows/System32/ssh.exe",
            "CommandLine": "ssh -L 10024:example:443",
        },
    )

    from intent_gateway.cloud_experiment import CloudExperimentError

    try:
        experiment._retire_management_tunnel(
            {"resources": {"instances": {"load": {"instance_id": "i-load"}}}},
            10024,
            pid_file,
        )
    except CloudExperimentError as exc:
        assert "unexpected process" in str(exc)
    else:
        raise AssertionError("an unrelated listener must not be terminated")


def test_retry_faults_archives_exact_failed_attempt_and_resets_state(tmp_path: Path, monkeypatch):
    experiment = CloudExperiment(
        tmp_path,
        "current-run",
        region="cn-hangzhou",
        client=EmptyAuditClient(),
    )
    experiment.paths.ensure()
    attempt = "formal-faults-v1-0123456789ab"
    experiment._save_state(
        {
            "project": "intent-gateway-paper",
            "run_id": "current-run",
            "status": "faults-running",
            "faults_attempt": attempt,
            "faults_started_at_utc": "2026-08-08T00:00:00+00:00",
            "resources": {"instances": {"load": {"instance_id": "i-load"}}},
        }
    )
    (experiment.paths.artifact / "faults-launch.json").write_text("{}\n", encoding="utf-8")
    commands: list[str] = []
    monkeypatch.setattr(experiment, "_renew_management_endpoint", lambda _state: ("host", 22))

    def fake_remote(_state, _host, _port, _key, command, **_kwargs):
        commands.append(command)
        return {"exit_code": 0, "stdout": "1\n" if "exit.status" in command else "", "stderr": ""}

    monkeypatch.setattr(experiment, "_ssh_idempotent_required", fake_remote)

    result = experiment.retry_faults()

    state = experiment._load_state()
    assert result["next_state"] == "performance-complete"
    assert state["status"] == "performance-complete"
    assert "faults_attempt" not in state
    assert state["failed_fault_attempts"][0]["attempt"] == attempt
    assert (experiment.paths.runtime / "failed-attempts" / attempt / "faults-launch.json").is_file()
    assert not (experiment.paths.artifact / "failed-attempts").exists()
    assert "failed-faults" in commands[1]


def test_retry_faults_rejects_running_or_successful_attempt(tmp_path: Path, monkeypatch):
    experiment = CloudExperiment(
        tmp_path,
        "current-run",
        region="cn-hangzhou",
        client=EmptyAuditClient(),
    )
    experiment.paths.ensure()
    experiment._save_state(
        {
            "project": "intent-gateway-paper",
            "run_id": "current-run",
            "status": "faults-running",
            "faults_attempt": "formal-faults-v1-0123456789ab",
            "resources": {"instances": {"load": {"instance_id": "i-load"}}},
        }
    )
    monkeypatch.setattr(experiment, "_renew_management_endpoint", lambda _state: ("host", 22))
    monkeypatch.setattr(
        experiment,
        "_ssh_idempotent_required",
        lambda *_args, **_kwargs: {"exit_code": 0, "stdout": "0\n", "stderr": ""},
    )

    from intent_gateway.cloud_experiment import CloudExperimentError

    try:
        experiment.retry_faults()
    except CloudExperimentError as exc:
        assert "completed nonzero" in str(exc)
    else:
        raise AssertionError("a successful attempt must never be archived for retry")
