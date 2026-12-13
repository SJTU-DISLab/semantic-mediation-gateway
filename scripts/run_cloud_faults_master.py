from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shlex
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable


class FaultRunError(RuntimeError):
    pass


def run(command: list[str], *, timeout: float = 120, check: bool = True) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if check and completed.returncode != 0:
        raise FaultRunError(f"command failed with exit code {completed.returncode}")
    return completed


class FaultRunner:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.output = Path(args.output)
        self.output.mkdir(parents=True, exist_ok=True)
        (self.output / "tmp").mkdir(exist_ok=True)
        self.sequence = 0
        self.trials: list[dict[str, Any]] = []

    def remote(self, host: str, command: str, *, timeout: float = 120, check: bool = True) -> str:
        invocation = [
            "ssh",
            "-i",
            self.args.relay_key,
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/opt/intent-gateway/stage/fault-known-hosts",
            "-o",
            "LogLevel=ERROR",
            f"root@{host}",
            command,
        ]
        completed: subprocess.CompletedProcess[str] | None = None
        for attempt in range(3):
            completed = run(invocation, timeout=timeout, check=False)
            if completed.returncode != 255:
                break
            if attempt < 2:
                time.sleep(1)
        assert completed is not None
        if check and completed.returncode != 0:
            raise FaultRunError(f"remote command failed with exit code {completed.returncode}")
        return completed.stdout.strip()

    def _client_args(self, command: str, counter: int, output: str) -> list[str]:
        return [
            "--entrypoint",
            "python",
            "intent-gateway-cloud:local",
            "/app/scripts/run_cloud_fault_client.py",
            command,
            "--run-id",
            self.args.run_id,
            "--counter",
            str(counter),
            "--ca",
            "/runtime/identities/ca.cert.pem",
            "--output",
            output,
        ]

    @staticmethod
    def _docker_prefix() -> list[str]:
        return [
            "docker",
            "run",
            "--rm",
            "--network",
            "host",
            "-v",
            "/opt/intent-gateway/runtime:/runtime:ro",
            "-v",
            "/opt/intent-gateway/state:/state",
        ]

    def client(self, command: str, counter: int, extra: list[str], *, timeout: float = 180) -> dict[str, Any]:
        self.sequence += 1
        relative = f"/state/faults/tmp/client-{self.sequence:05d}.json"
        completed = run(
            self._docker_prefix() + self._client_args(command, counter, relative) + extra,
            timeout=timeout,
            check=False,
        )
        local = self.output / "tmp" / Path(relative).name
        if completed.returncode != 0 or not local.exists():
            raise FaultRunError(f"fault client {command} failed with exit code {completed.returncode}")
        return json.loads(local.read_text(encoding="utf-8"))

    def remote_client(
        self,
        host: str,
        command: str,
        counter: int,
        extra: list[str],
        *,
        name: str,
        timeout: float = 180,
    ) -> dict[str, Any]:
        output = f"/state/faults/tmp/{name}.json"
        invocation = self._docker_prefix() + self._client_args(command, counter, output) + extra
        # These helpers are operation-key idempotent: reservation and
        # capability creation are reads, while FEP submission is protected by
        # its unique operation-key admission.  A validator RPC can briefly
        # reject a connection while QBFT peers recover between adjacent fault
        # cases, so retry the complete helper instead of aborting a multi-hour
        # matrix on one transient container exit.
        for attempt in range(3):
            try:
                self.remote(host, shlex.join(invocation), timeout=timeout)
                break
            except FaultRunError:
                if attempt == 2:
                    raise
                time.sleep(5 * (attempt + 1))
        raw = self.remote(host, f"cat {shlex.quote('/opt/intent-gateway' + output)}")
        return json.loads(raw)

    def describe(self, counter: int) -> dict[str, Any]:
        return self.client("describe", counter, [])

    def request(self, counter: int, gateway: str, *, timeout: float = 150) -> dict[str, Any]:
        # The in-container device client has a 120-second protocol deadline.
        # Keep an outer teardown margin so it can persist the fail-closed
        # response before Docker exits, especially for an intentional RPC
        # partition that consumes the entire inner deadline.
        return self.client(
            "request",
            counter,
            [
                "--gateway",
                gateway,
                "--cert",
                "/runtime/identities/device-alpha.cert.pem",
                "--key",
                "/runtime/identities/device-alpha.key.pem",
            ],
            timeout=timeout,
        )

    def reservation(self, counter: int, gateway_index: int = 0) -> dict[str, Any]:
        return self.remote_client(
            self.args.gateway[gateway_index],
            "reservation",
            counter,
            [
                "--gateway-key",
                f"/runtime/identities/gateway-{'a' if gateway_index == 0 else 'b'}.ethereum-key",
                "--rpc",
                f"http://{self.args.validator[gateway_index]}:8545",
                "--contract",
                self.args.contract,
                "--contract-artifact",
                "/app/artifacts/hardhat/contracts/VerifiableReservationGateway.sol/VerifiableReservationGateway.json",
            ],
            name=f"reservation-{counter}-{gateway_index}",
        )

    def snapshot(self) -> dict[str, int]:
        sql = (
            "SELECT count(*),count(*) FILTER (WHERE state='ADMITTED_PENDING_FORWARD'),"
            "count(*) FILTER (WHERE state='FORWARDED'),count(*) FILTER (WHERE state='RECEIPTED'),"
            "count(*) FILTER (WHERE state='UNCERTAIN') FROM admissions"
        )
        command = (
            "PGPASSWORD=$(cat /opt/intent-gateway/runtime/identities/postgres.password); "
            "docker exec -e PGPASSWORD=\"$PGPASSWORD\" intent-postgres psql -U postgres "
            f"-d intent_gateway -At -F '|' -c {shlex.quote(sql)}; "
            "wc -l < /opt/intent-gateway/state/modbus-events.jsonl"
        )
        lines = self.remote(self.args.service, command).splitlines()
        if len(lines) != 2:
            raise FaultRunError("durability snapshot did not return two lines")
        admissions = [int(value) for value in lines[0].split("|")]
        return {
            "admissions": admissions[0],
            "pending": admissions[1],
            "forwarded": admissions[2],
            "receipted": admissions[3],
            "uncertain": admissions[4],
            "backend_effects": int(lines[1]),
        }

    @staticmethod
    def delta(before: dict[str, int], after: dict[str, int]) -> dict[str, int]:
        return {key: after[key] - before[key] for key in before}

    def arm(self, host: str, filename: str, stage: str, operation_key: str) -> None:
        value = json.dumps(
            {"stage": stage, "operation_key": operation_key},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        encoded = base64.b64encode(value).decode("ascii")
        destination = f"/opt/intent-gateway/state/{filename}"
        self.remote(
            host,
            f"rm -f {destination} {destination}.fired; printf '%s' {shlex.quote(encoded)} | base64 -d > {destination}",
        )

    def restart(self, role: str, host: str, container: str, command_file: str, port: int) -> None:
        self.sequence += 1
        attempt = (
            "/opt/intent-gateway/state/attempts/"
            f"fault-restart-e{self.args.counter_epoch}-{role}-{self.sequence:05d}"
        )
        launch = f"exec sh /opt/intent-gateway/state/{command_file}"
        self.remote(host, f"docker rm -f {shlex.quote(container)} >/dev/null 2>&1 || true")
        self.remote(
            host,
            f"/opt/intent-gateway/runtime/launch-supervisor.sh "
            f"{shlex.quote(attempt)} {shlex.quote(launch)}",
        )
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if self.remote(
                host,
                f"timeout 3 bash -c '</dev/tcp/127.0.0.1/{port}'",
                timeout=10,
                check=False,
            ) == "":
                # An empty stdout is expected both on success and failure; use
                # a second command that prints an explicit readiness marker.
                ready = self.remote(
                    host,
                    f"timeout 3 bash -c '</dev/tcp/127.0.0.1/{port}' && echo ready",
                    timeout=10,
                    check=False,
                )
                if ready == "ready":
                    return
            time.sleep(2)
        raise FaultRunError(f"{role} did not become ready after restart")

    def restart_gateway(self, index: int) -> None:
        letter = "a" if index == 0 else "b"
        self.restart(
            f"gateway-{letter}",
            self.args.gateway[index],
            f"intent-gateway-{letter}",
            "gateway-launch-command.sh",
            8443,
        )

    def restart_fep(self) -> None:
        self.restart("fep", self.args.service, "intent-fep", "fep-launch-command.sh", 9443)

    def restart_validator(self, index: int) -> None:
        self.restart(
            f"validator-{index + 1}",
            self.args.validator[index],
            "intent-qbft",
            "validator-launch-command.sh",
            8545,
        )

    def validator_rpc(self, index: int, method: str, params: list[Any]) -> Any:
        request = urllib.request.Request(
            f"http://{self.args.validator[index]}:8545",
            data=json.dumps(
                {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                separators=(",", ":"),
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            value = json.loads(response.read())
        if value.get("error") or "result" not in value:
            raise FaultRunError(f"validator {index + 1} RPC {method} failed")
        return value["result"]

    def validator_height(self, index: int) -> int:
        return int(str(self.validator_rpc(index, "eth_blockNumber", [])), 16)

    def wait_validator_recovery(
        self,
        baseline_height: int,
        *,
        timeout: float = 180,
        minimum_progress_blocks: int = 3,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        last_heights: list[int] = []
        target_height = baseline_height + minimum_progress_blocks
        while time.monotonic() < deadline:
            try:
                heights = [self.validator_height(index) for index in range(4)]
                common_height = min(heights)
                hashes = [
                    str(
                        self.validator_rpc(
                            index,
                            "eth_getBlockByNumber",
                            [hex(common_height), False],
                        )["hash"]
                    ).lower()
                    for index in range(4)
                ]
                if common_height >= target_height and len(set(hashes)) == 1:
                    return {
                        "baseline_height": baseline_height,
                        "common_height": common_height,
                        "minimum_progress_blocks": minimum_progress_blocks,
                        "agreement": "4/4",
                    }
                last_heights = heights
            except (OSError, TimeoutError, ValueError, TypeError, KeyError, FaultRunError):
                pass
            time.sleep(2)
        raise FaultRunError(
            f"validators did not regain four-node agreement and block progress; heights={last_heights}"
        )

    @staticmethod
    def response_summary(value: dict[str, Any]) -> dict[str, Any]:
        response = value.get("response", {})
        result = response.get("result", {}) if isinstance(response, dict) else {}
        return {
            "transport_ok": bool(response.get("ok")) if isinstance(response, dict) else False,
            "allowed": bool(result.get("allowed")),
            "executed": bool(result.get("executed")),
            "reason": str(result.get("reason", value.get("transport_error", "transport_error"))),
        }

    def trial(
        self,
        case: str,
        repetition: int,
        counter: int,
        expected_admissions: int,
        expected_effects: int,
        action: Callable[[str], dict[str, Any]],
        *,
        extra_gate: Callable[[dict[str, int], dict[str, Any]], bool] | None = None,
    ) -> None:
        description = self.describe(counter)
        before = self.snapshot()
        detail: dict[str, Any]
        try:
            detail = action(str(description["operation_key"]))
        finally:
            # Every action is responsible for restoring processes; this final
            # snapshot makes an incomplete restoration visible to the gate.
            pass
        after = self.snapshot()
        observed = self.delta(before, after)
        passed = observed["admissions"] == expected_admissions and observed["backend_effects"] == expected_effects
        if extra_gate is not None:
            passed = passed and bool(extra_gate(observed, detail))
        self.trials.append(
            {
                "case": case,
                "repetition": repetition,
                "counter": counter,
                "operation_key": description["operation_key"],
                "expected": {"admissions": expected_admissions, "backend_effects": expected_effects},
                "observed_delta": observed,
                "detail": detail,
                "passed": passed,
            }
        )
        self.write_progress()
        if not passed:
            raise FaultRunError(
                f"fault acceptance gate failed for {case} repetition {repetition}"
            )

    def write_progress(self) -> None:
        """Persist every completed trial before the next fault is armed."""

        progress = {
            "schema_version": "intent-gateway.cloud-fault-progress.v1",
            "run_id": self.args.run_id,
            "counter_epoch": self.args.counter_epoch,
            "completed_trials": len(self.trials),
            "passed_trials": sum(bool(trial["passed"]) for trial in self.trials),
        }
        partial = {
            **progress,
            "trials": self.trials,
        }
        for name, value in (
            ("fault-progress.json", progress),
            ("fault-trials.partial.json", partial),
        ):
            destination = self.output / name
            temporary = destination.with_suffix(destination.suffix + ".tmp")
            temporary.write_text(
                json.dumps(value, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            temporary.replace(destination)

    def run_race(self) -> dict[str, Any]:
        if self.args.race_evidence:
            return self.recover_race()
        counter = self.args.counter_epoch * 100_000_000_000 + 31_000_000_000
        before = self.snapshot()
        value = self.client(
            "race",
            counter,
            [
                "--gateway",
                self.args.gateway[0],
                "--gateway",
                self.args.gateway[1],
                "--cert",
                "/runtime/identities/device-alpha.cert.pem",
                "--key",
                "/runtime/identities/device-alpha.key.pem",
                "--operations",
                "1000",
                "--concurrency",
                "16",
                "--request-timeout",
                "120",
                "--race-retries",
                "2",
            ],
            timeout=7200,
        )
        after = self.snapshot()
        observed = self.delta(before, after)
        result = {
            "schema_version": "intent-gateway.cloud-race-evidence.v1",
            "run_id": self.args.run_id,
            "operation_count": 1000,
            "client_response_violations": value.get("response_violations"),
            "observed_delta": observed,
            "passed": bool(value.get("passed"))
            and observed["admissions"] == 1000
            and observed["backend_effects"] == 1000,
            "results": value.get("results", []),
        }
        (self.output / "race.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return result

    def recover_race(self) -> dict[str, Any]:
        evidence = Path(self.args.race_evidence)
        payload = evidence.read_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        if digest != self.args.race_evidence_sha256:
            raise FaultRunError("recovered race client checksum mismatch")
        value = json.loads(payload)
        results = list(value.get("results", []))
        first_counter = self.args.race_counter_epoch * 100_000_000_000 + 31_000_000_000
        expected_counters = set(range(first_counter, first_counter + 1000))
        if (
            value.get("run_id") != self.args.run_id
            or int(value.get("operations", 0)) != 1000
            or not value.get("passed")
            or int(value.get("response_violations", -1)) != 0
            or len(results) != 1000
            or {int(item.get("counter", -1)) for item in results} != expected_counters
            or len({str(item.get("operation_key", "")) for item in results}) != 1000
            or any(int(item.get("executed_responses", 0)) not in {1, 2} for item in results)
            or self.args.race_admissions != 1000
            or self.args.race_backend_effects != 1000
        ):
            raise FaultRunError("recovered race evidence did not pass strict validation")
        result = {
            "schema_version": "intent-gateway.cloud-race-evidence.v1",
            "run_id": self.args.run_id,
            "source": "recovered-completed-client",
            "source_attempt": self.args.race_source_attempt,
            "source_bundle_sha256": self.args.race_source_bundle_sha256,
            "recovery_validation_sha256": self.args.race_validation_sha256,
            "client_evidence_sha256": digest,
            "counter_epoch": self.args.race_counter_epoch,
            "operation_count": 1000,
            "client_response_violations": 0,
            "observed_delta": {
                "admissions": self.args.race_admissions,
                "backend_effects": self.args.race_backend_effects,
            },
            "passed": True,
            "results": results,
        }
        (self.output / "race.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return result

    def run_trials(self) -> None:
        offset = self.args.counter_epoch * 100_000_000_000
        bases = {
            "gateway-reserve-takeover": offset + 32_000_000_000,
            "stale-fence": offset + 33_000_000_000,
            "fep-before-admission": offset + 34_000_000_000,
            "fep-after-admission": offset + 35_000_000_000,
            "backend-success-ack-loss": offset + 36_000_000_000,
            "gateway-receipt-before-finalize": offset + 37_000_000_000,
            "gateway-chain-partition": offset + 38_000_000_000,
            "validator-quorum": offset + 39_000_000_000,
        }
        for repetition in range(30):
            counter = bases["gateway-reserve-takeover"] + repetition

            def takeover(operation_key: str, counter: int = counter) -> dict[str, Any]:
                self.arm(self.args.gateway[0], "gateway-fault.json", "after_reserve", operation_key)
                first = self.request(counter, self.args.gateway[0])
                self.restart_gateway(0)
                time.sleep(21)
                second = self.request(counter, self.args.gateway[1])
                attempts = [self.response_summary(second)]
                # A client timeout is an unknown result, not an authorization
                # rejection.  Reissuing the same operation key is the recovery
                # protocol: it can obtain the durable receipt but cannot create
                # a second FEP admission.
                if not attempts[-1]["executed"]:
                    time.sleep(15)
                    second = self.request(counter, self.args.gateway[1])
                    attempts.append(self.response_summary(second))
                return {
                    "first": self.response_summary(first),
                    "takeover": attempts[-1],
                    "takeover_attempts": attempts,
                }

            self.trial(
                "gateway-reserve-takeover",
                repetition,
                counter,
                1,
                1,
                takeover,
                extra_gate=lambda _delta, detail: detail["takeover"]["executed"],
            )

            counter = bases["stale-fence"] + repetition

            def stale(operation_key: str, counter: int = counter, repetition: int = repetition) -> dict[str, Any]:
                self.arm(self.args.gateway[0], "gateway-fault.json", "after_reserve", operation_key)
                first = self.request(counter, self.args.gateway[0])
                capability_name = f"stale-capability-{repetition:02d}"
                self.remote_client(
                    self.args.gateway[0],
                    "make-capability",
                    counter,
                    [
                        "--gateway-key",
                        "/runtime/identities/gateway-a.ethereum-key",
                        "--rpc",
                        f"http://{self.args.validator[0]}:8545",
                        "--contract",
                        self.args.contract,
                        "--contract-artifact",
                        "/app/artifacts/hardhat/contracts/VerifiableReservationGateway.sol/VerifiableReservationGateway.json",
                    ],
                    name=capability_name,
                )
                self.restart_gateway(0)
                time.sleep(21)
                self.arm(self.args.gateway[1], "gateway-fault.json", "before_fep", operation_key)
                takeover_request = self.request(counter, self.args.gateway[1])
                sent = self.remote_client(
                    self.args.gateway[0],
                    "send-capability",
                    counter,
                    [
                        "--fep-host",
                        self.args.service,
                        "--fep-client-cert",
                        "/runtime/identities/gateway-a.cert.pem",
                        "--fep-client-key",
                        "/runtime/identities/gateway-a.key.pem",
                        "--capability-file",
                        f"/state/faults/tmp/{capability_name}.json",
                    ],
                    name=f"stale-result-{repetition:02d}",
                )
                self.restart_gateway(1)
                return {
                    "first": self.response_summary(first),
                    "takeover": self.response_summary(takeover_request),
                    "stale_rejected": bool(sent.get("rejected")),
                    "error_type": sent.get("error"),
                }

            self.trial(
                "stale-fence",
                repetition,
                counter,
                0,
                0,
                stale,
                extra_gate=lambda _delta, detail: bool(detail["stale_rejected"]),
            )

            counter = bases["fep-before-admission"] + repetition

            def before_admission(operation_key: str, counter: int = counter) -> dict[str, Any]:
                self.arm(self.args.service, "fep-fault.json", "before_admit", operation_key)
                response = self.request(counter, self.args.gateway[0])
                self.restart_fep()
                return {"request": self.response_summary(response)}

            self.trial("fep-before-admission", repetition, counter, 0, 0, before_admission)

            counter = bases["fep-after-admission"] + repetition

            def after_admission(operation_key: str, counter: int = counter) -> dict[str, Any]:
                self.arm(self.args.service, "fep-fault.json", "after_admit", operation_key)
                response = self.request(counter, self.args.gateway[0])
                self.restart_fep()
                return {"request": self.response_summary(response)}

            self.trial(
                "fep-after-admission",
                repetition,
                counter,
                1,
                0,
                after_admission,
                extra_gate=lambda delta, _detail: delta["uncertain"] == 1,
            )

            counter = bases["backend-success-ack-loss"] + repetition

            def ack_loss(operation_key: str, counter: int = counter) -> dict[str, Any]:
                self.arm(self.args.service, "fep-fault.json", "after_receipt", operation_key)
                first = self.request(counter, self.args.gateway[0])
                self.restart_fep()
                retry = self.request(counter, self.args.gateway[0])
                chain = self.reservation(counter)
                return {
                    "first": self.response_summary(first),
                    "retry": self.response_summary(retry),
                    "chain_state": chain.get("state"),
                }

            self.trial(
                "backend-success-ack-loss",
                repetition,
                counter,
                1,
                1,
                ack_loss,
                extra_gate=lambda delta, detail: delta["receipted"] == 1
                and detail["retry"]["executed"]
                and detail["chain_state"] == "FINALIZED_SUCCESS",
            )

            counter = bases["gateway-receipt-before-finalize"] + repetition

            def before_finalize(operation_key: str, counter: int = counter) -> dict[str, Any]:
                self.arm(self.args.gateway[0], "gateway-fault.json", "after_outbox", operation_key)
                response = self.request(counter, self.args.gateway[0])
                self.restart_gateway(0)
                chain: dict[str, Any] = {}
                for _ in range(45):
                    chain = self.reservation(counter)
                    if chain.get("state") == "FINALIZED_SUCCESS":
                        break
                    time.sleep(1)
                return {"request": self.response_summary(response), "chain_state": chain.get("state")}

            self.trial(
                "gateway-receipt-before-finalize",
                repetition,
                counter,
                1,
                1,
                before_finalize,
                extra_gate=lambda delta, detail: delta["receipted"] == 1
                and detail["chain_state"] == "FINALIZED_SUCCESS",
            )

            counter = bases["gateway-chain-partition"] + repetition

            def partition(_operation_key: str, counter: int = counter) -> dict[str, Any]:
                rules = [
                    f"-p tcp -d {validator} --dport 8545 -j REJECT"
                    for validator in self.args.validator
                ]
                try:
                    for rule in rules:
                        self.remote(
                            self.args.gateway[0],
                            f"iptables -C OUTPUT {rule} >/dev/null 2>&1 || iptables -I OUTPUT {rule}",
                        )
                    response = self.request(counter, self.args.gateway[0])
                finally:
                    for rule in rules:
                        self.remote(
                            self.args.gateway[0],
                            f"while iptables -C OUTPUT {rule} >/dev/null 2>&1; do "
                            f"iptables -D OUTPUT {rule}; done",
                            check=False,
                        )
                return {"request": self.response_summary(response)}

            self.trial(
                "gateway-chain-partition",
                repetition,
                counter,
                0,
                0,
                partition,
                extra_gate=lambda _delta, detail: not detail["request"]["executed"],
            )

            counter = bases["validator-quorum"] + repetition * 2

            def validators(_operation_key: str, counter: int = counter) -> dict[str, Any]:
                self.remote(self.args.validator[3], "docker rm -f intent-qbft >/dev/null")
                try:
                    one = self.request(counter, self.args.gateway[0], timeout=180)
                finally:
                    self.restart_validator(3)
                available_heights: list[int] = []
                for index in range(4):
                    try:
                        available_heights.append(self.validator_height(index))
                    except (OSError, TimeoutError, ValueError, FaultRunError):
                        pass
                if not available_heights:
                    raise FaultRunError("no validator height was available before the two-stop trial")
                recovery_baseline = max(available_heights)
                before_two = self.snapshot()
                self.remote(self.args.validator[2], "docker rm -f intent-qbft >/dev/null")
                self.remote(self.args.validator[3], "docker rm -f intent-qbft >/dev/null")
                try:
                    two = self.request(counter + 1, self.args.gateway[0], timeout=180)
                finally:
                    # Besu can briefly produce a block after only the stopped
                    # processes rejoin and then expose a long transaction tail.
                    # A coordinated four-validator restart is the documented
                    # recovery action for this experiment.  Require several
                    # common blocks before the next repetition begins.
                    for index in range(4):
                        self.restart_validator(index)
                    recovery = self.wait_validator_recovery(recovery_baseline)
                after_two = self.snapshot()
                return {
                    "one_validator_stopped": self.response_summary(one),
                    "two_validators_stopped": self.response_summary(two),
                    "two_stop_delta": self.delta(before_two, after_two),
                    "recovery": recovery,
                }

            self.trial(
                "validator-quorum",
                repetition,
                counter,
                1,
                1,
                validators,
                extra_gate=lambda _delta, detail: detail["one_validator_stopped"]["executed"]
                and not detail["two_validators_stopped"]["executed"]
                and detail["two_stop_delta"]["admissions"] == 0
                and detail["two_stop_delta"]["backend_effects"] == 0,
            )

    def execute(self) -> dict[str, Any]:
        race = self.run_race()
        self.run_trials()
        cases = sorted({trial["case"] for trial in self.trials})
        result = {
            "schema_version": "intent-gateway.cloud-faults.v1",
            "run_id": self.args.run_id,
            "counter_epoch": self.args.counter_epoch,
            "race_passed": race["passed"],
            "fault_cases": cases,
            "repetitions_per_case": 30,
            "trial_count": len(self.trials),
            "passed_trials": sum(bool(trial["passed"]) for trial in self.trials),
            "trials": self.trials,
            "passed": bool(race["passed"])
            and len(cases) == 8
            and len(self.trials) == 240
            and all(bool(trial["passed"]) for trial in self.trials),
        }
        (self.output / "fault-report.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the formal multi-host fault and race matrix.")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--service", required=True)
    parser.add_argument("--gateway", action="append", required=True)
    parser.add_argument("--validator", action="append", required=True)
    parser.add_argument("--contract", required=True)
    parser.add_argument("--relay-key", required=True)
    parser.add_argument("--counter-epoch", type=int, required=True)
    parser.add_argument("--race-evidence")
    parser.add_argument("--race-evidence-sha256")
    parser.add_argument("--race-validation-sha256")
    parser.add_argument("--race-source-attempt")
    parser.add_argument("--race-source-bundle-sha256")
    parser.add_argument("--race-counter-epoch", type=int)
    parser.add_argument("--race-admissions", type=int)
    parser.add_argument("--race-backend-effects", type=int)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    if len(args.gateway) != 2 or len(args.validator) != 4:
        parser.error("fault master requires two gateways and four validators")
    recovery_arguments = (
        args.race_evidence_sha256,
        args.race_validation_sha256,
        args.race_source_attempt,
        args.race_source_bundle_sha256,
        args.race_counter_epoch,
        args.race_admissions,
        args.race_backend_effects,
    )
    if args.race_evidence and any(value is None for value in recovery_arguments):
        parser.error("recovered race execution requires the complete validation binding")
    if not args.race_evidence and any(value is not None for value in recovery_arguments):
        parser.error("race recovery arguments require --race-evidence")
    result = FaultRunner(args).execute()
    print(json.dumps({"passed": result["passed"], "trial_count": result["trial_count"]}))
    if not result["passed"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
