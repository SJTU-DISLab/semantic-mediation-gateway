from __future__ import annotations

import hashlib
import base64
import gzip
import json
import math
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .cloud_materials import sha256_file, write_cloud_identities


PROJECT_TAG = "intent-gateway-paper"
DEFAULT_REGION = "cn-hangzhou"
DEFAULT_INSTANCE_TYPES = ("ecs.c7a.xlarge", "ecs.c7.xlarge")
MAX_BUDGET_CNY = 1300.0
MAX_LIFETIME_HOURS = 60
DOCKER_STATIC_VERSION = "27.5.1"
CLOUD_IMAGES = (
    "intent-gateway-cloud:local",
    "hyperledger/besu:24.12.2",
    "postgres:16.4-alpine",
    "eclipse-mosquitto:2.0.20",
)
ROLES = (
    "validator-1",
    "validator-2",
    "validator-3",
    "validator-4",
    "gateway-a",
    "gateway-b",
    "service",
    "load",
)
ROLE_SECURITY_GROUP = {
    "validator-1": "validator",
    "validator-2": "validator",
    "validator-3": "validator",
    "validator-4": "validator",
    "gateway-a": "gateway",
    "gateway-b": "gateway",
    "service": "service",
    "load": "load",
}


class CloudExperimentError(RuntimeError):
    pass


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def validate_run_id(value: str) -> str:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{5,47}", value):
        raise CloudExperimentError("run id must be 6-48 lowercase letters, digits, or hyphens")
    return value


def validate_admin_cidr(value: str) -> str:
    if not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}/32", value):
        raise CloudExperimentError("admin CIDR must be one IPv4 /32")
    octets = value[:-3].split(".")
    if any(int(octet) > 255 for octet in octets):
        raise CloudExperimentError("admin CIDR contains an invalid IPv4 address")
    return value


class AliyunCLI:
    def __init__(self, region: str = DEFAULT_REGION):
        self.region = region

    def call(self, product: str, operation: str, parameters: Mapping[str, Any] | None = None) -> dict[str, Any]:
        command = ["aliyun", product, operation, "--region", self.region]
        for key, value in (parameters or {}).items():
            if value is None:
                continue
            if isinstance(value, bool):
                rendered = "true" if value else "false"
            else:
                rendered = str(value)
            command.extend([f"--{key}", rendered])
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if completed.returncode != 0:
            message = self._redact_error((completed.stderr or completed.stdout).strip())
            raise CloudExperimentError(f"Aliyun {product}.{operation} failed: {message}")
        try:
            value = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise CloudExperimentError(f"Aliyun {product}.{operation} returned non-JSON output") from exc
        if not isinstance(value, dict):
            raise CloudExperimentError(f"Aliyun {product}.{operation} returned an invalid response")
        return value

    @staticmethod
    def _redact_error(value: str) -> str:
        redacted = re.sub(
            r"(?i)(AccessKeyId|AccessKeySecret|SecurityToken|Signature)=([^&\s\"]+)",
            r"\1=<redacted>",
            value,
        )
        redacted = re.sub(r"(?i)\b(LTAI[A-Za-z0-9]+|STS\.[A-Za-z0-9]+)\b", "<redacted>", redacted)
        return redacted


@dataclass(slots=True)
class CloudPaths:
    root: Path
    run_id: str

    @property
    def runtime(self) -> Path:
        return self.root / "tmp" / "cloud" / self.run_id

    @property
    def artifact(self) -> Path:
        return self.root / "artifacts" / "cloud_experiment" / self.run_id

    @property
    def state_file(self) -> Path:
        return self.runtime / "state.json"

    @property
    def plan_file(self) -> Path:
        return self.artifact / "plan.json"

    def ensure(self) -> None:
        self.runtime.mkdir(parents=True, exist_ok=True)
        self.artifact.mkdir(parents=True, exist_ok=True)


class CloudExperiment:
    def __init__(
        self,
        root: Path,
        run_id: str,
        *,
        region: str = DEFAULT_REGION,
        owner: str = "research",
        client: AliyunCLI | None = None,
    ):
        self.root = root.resolve()
        self.run_id = validate_run_id(run_id)
        self.region = region
        self.owner = owner
        self.client = client or AliyunCLI(region)
        self.paths = CloudPaths(self.root, self.run_id)

    def audit(self, *, project_wide: bool = False) -> dict[str, Any]:
        tags = self._tag_filters(None if project_wide else self.run_id)
        resources: dict[str, list[str]] = {}
        instances = self.client.call(
            "ecs",
            "DescribeInstances",
            {"RegionId": self.region, "PageSize": 100, **tags},
        )
        resources["instances"] = sorted(
            str(item["InstanceId"]) for item in instances.get("Instances", {}).get("Instance", [])
        )
        disks = self.client.call(
            "ecs",
            "DescribeDisks",
            {"RegionId": self.region, "PageSize": 100, **tags},
        )
        resources["disks"] = sorted(str(item["DiskId"]) for item in disks.get("Disks", {}).get("Disk", []))
        for label, operation, container, item_name, id_name, page_size in (
            ("vpcs", "DescribeVpcs", "Vpcs", "Vpc", "VpcId", 50),
            ("vswitches", "DescribeVSwitches", "VSwitches", "VSwitch", "VSwitchId", 50),
            ("security_groups", "DescribeSecurityGroups", "SecurityGroups", "SecurityGroup", "SecurityGroupId", 50),
            ("eips", "DescribeEipAddresses", "EipAddresses", "EipAddress", "AllocationId", 100),
        ):
            product = "ecs" if label == "security_groups" else "vpc"
            response = self.client.call(product, operation, {"RegionId": self.region, "PageSize": page_size, **tags})
            resources[label] = sorted(
                str(item[id_name]) for item in response.get(container, {}).get(item_name, [])
            )
        # DescribeKeyPairs accepts at most 50 entries per page, unlike the
        # instance and disk endpoints used above.
        key_parameters: dict[str, Any] = {"RegionId": self.region, "PageSize": 50}
        if not project_wide:
            key_parameters["KeyPairName"] = self._name("ssh")
        response = self.client.call("ecs", "DescribeKeyPairs", key_parameters)
        key_names = [
            str(item["KeyPairName"])
            for item in response.get("KeyPairs", {}).get("KeyPair", [])
        ]
        resources["key_pairs"] = sorted(
            name for name in key_names if not project_wide or name.startswith("igw-")
        )
        result = {
            "schema_version": "intent-gateway.cloud-audit.v1",
            "generated_at_utc": utc_now().isoformat(),
            "region": self.region,
            "project": PROJECT_TAG,
            "run_id": None if project_wide else self.run_id,
            "resources": resources,
            "total": sum(len(values) for values in resources.values()),
        }
        return result

    def plan(self) -> dict[str, Any]:
        self.paths.ensure()
        image = self._select_image()
        selected: tuple[str, str, dict[str, Any], dict[str, Any], dict[str, Any]] | None = None
        errors: list[str] = []
        for zone in self._zones():
            inventory = self._available_instance_types(zone)
            for instance_type in DEFAULT_INSTANCE_TYPES:
                if inventory.get(instance_type) != "WithStock":
                    errors.append(f"{zone}/{instance_type}: inventory is {inventory.get(instance_type, 'Absent')}")
                    continue
                try:
                    price_regular = self._describe_price(zone, image["ImageId"], instance_type, 7, 60)
                    price_load = self._describe_price(zone, image["ImageId"], instance_type, 1, 120)
                except CloudExperimentError as exc:
                    errors.append(f"{zone}/{instance_type}: {exc}")
                    continue
                selected = (
                    zone,
                    instance_type,
                    price_regular,
                    price_load,
                    {"status_category": inventory[instance_type], "requested_nodes": 8},
                )
                break
            if selected:
                break
        if selected is None:
            raise CloudExperimentError("no quoted eight-node configuration is available: " + " | ".join(errors[-6:]))
        zone, instance_type, regular_price, load_price, inventory_evidence = selected
        hourly_compute = self._trade_price(regular_price) + self._trade_price(load_price)
        compute_upper = hourly_compute * MAX_LIFETIME_HOURS
        bandwidth_reserve = 50.0
        subtotal = compute_upper + bandwidth_reserve
        contingency = subtotal * 0.15
        forecast = subtotal + contingency
        if forecast > MAX_BUDGET_CNY:
            raise CloudExperimentError(
                f"forecast CNY {forecast:.2f} exceeds the authorized CNY {MAX_BUDGET_CNY:.2f} cap"
            )
        expires_at = utc_now() + timedelta(hours=MAX_LIFETIME_HOURS)
        body: dict[str, Any] = {
            "schema_version": "intent-gateway.cloud-plan.v1",
            "generated_at_utc": utc_now().isoformat(),
            "project": PROJECT_TAG,
            "run_id": self.run_id,
            "owner": self.owner,
            "region": self.region,
            "zone": zone,
            "image": image,
            "instance_type": instance_type,
            "inventory_evidence": inventory_evidence,
            "roles": list(ROLES),
            "system_disk_gib": {role: 120 if role == "load" else 60 for role in ROLES},
            "charge_type": "PostPaid",
            "price_currency": self._currency(regular_price) or self._currency(load_price) or "CNY",
            "hourly_compute_quote": hourly_compute,
            "maximum_lifetime_hours": MAX_LIFETIME_HOURS,
            "compute_upper_bound": compute_upper,
            "bandwidth_reserve": bandwidth_reserve,
            "contingency_rate": 0.15,
            "forecast_upper_bound": forecast,
            "budget_cap": MAX_BUDGET_CNY,
            "auto_release_time_utc": expires_at.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "raw_quotes": {"seven_regular_nodes": regular_price, "load_node": load_price},
        }
        body["plan_sha256"] = sha256_json(body)
        self.paths.plan_file.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return body

    def provision(self, plan_sha256: str, admin_cidr: str) -> dict[str, Any]:
        validate_admin_cidr(admin_cidr)
        plan = self._load_plan(plan_sha256)
        state = self._load_state(required=False)
        if state and state.get("plan_sha256") != plan_sha256:
            resources = state.get("resources", {})
            if resources.get("instances") or resources.get("eip"):
                raise CloudExperimentError("existing runtime state belongs to a different approved plan")
            state["previous_plan_sha256"] = state.get("plan_sha256")
            state["plan_sha256"] = plan_sha256
            state["plan_revised_before_instances"] = True
            self._save_state(state)
        if state is None:
            audit = self.audit()
            if audit["total"]:
                raise CloudExperimentError("tagged resources already exist; reconcile them before provision")
        self.paths.ensure()
        if state is None:
            state = {
                "schema_version": "intent-gateway.cloud-state.v1",
                "project": PROJECT_TAG,
                "run_id": self.run_id,
                "region": self.region,
                "plan_sha256": plan_sha256,
                "created_at_utc": utc_now().isoformat(),
                "resources": {"security_groups": {}, "instances": {}},
            }
            self._save_state(state)
        resources = state["resources"]
        if not resources.get("key_pair_name"):
            self._ensure_ssh_key(state)
        common_tags = self._resource_tags(plan["auto_release_time_utc"])
        if not resources.get("vpc_id"):
            vpc = self.client.call(
                "vpc",
                "CreateVpc",
                {
                    "RegionId": self.region,
                    "VpcName": self._name("vpc"),
                    "CidrBlock": "10.20.0.0/16",
                    "ClientToken": self._client_token("vpc"),
                    **common_tags,
                },
            )
            resources["vpc_id"] = str(vpc["VpcId"])
            self._save_state(state)
        if not resources.get("vswitch_id"):
            self._wait_vpc_available(str(resources["vpc_id"]), timeout_s=180)
            vswitch = self.client.call(
                "vpc",
                "CreateVSwitch",
                {
                    "RegionId": self.region,
                    "ZoneId": plan["zone"],
                    "VpcId": resources["vpc_id"],
                    "VSwitchName": self._name("vsw"),
                    "CidrBlock": "10.20.1.0/24",
                    "ClientToken": self._client_token("vswitch"),
                    **common_tags,
                },
            )
            resources["vswitch_id"] = str(vswitch["VSwitchId"])
            self._save_state(state)
        for group in ("validator", "gateway", "service", "load"):
            if group in resources["security_groups"]:
                continue
            response = self.client.call(
                "ecs",
                "CreateSecurityGroup",
                {
                    "RegionId": self.region,
                    "VpcId": resources["vpc_id"],
                    "SecurityGroupName": self._name(f"sg-{group}"),
                    "SecurityGroupType": "normal",
                    "ClientToken": self._client_token(f"sg-{group}"),
                    **common_tags,
                },
            )
            resources["security_groups"][group] = str(response["SecurityGroupId"])
            self._save_state(state)
        if not state.get("security_rules_authorized"):
            self._authorize_security_groups(state, admin_cidr)
            state["security_rules_authorized"] = True
            self._save_state(state)
        for role in ROLES:
            if role in resources["instances"]:
                continue
            group_id = resources["security_groups"][ROLE_SECURITY_GROUP[role]]
            params = {
                "RegionId": self.region,
                "ZoneId": plan["zone"],
                "VSwitchId": resources["vswitch_id"],
                "SecurityGroupId": group_id,
                "InstanceType": plan["instance_type"],
                "ImageId": plan["image"]["ImageId"],
                "InstanceChargeType": "PostPaid",
                "Amount": 1,
                "MinAmount": 1,
                "InstanceName": self._name(role),
                "HostName": role,
                "KeyPairName": resources["key_pair_name"],
                "SystemDisk.Category": "cloud_essd",
                "SystemDisk.PerformanceLevel": "PL0",
                "SystemDisk.Size": int(plan["system_disk_gib"][role]),
                "InternetMaxBandwidthOut": 0,
                "AutoReleaseTime": plan["auto_release_time_utc"],
                "ClientToken": self._client_token(f"instance-{role}"),
                **common_tags,
                "Tag.5.Key": "Role",
                "Tag.5.Value": role,
            }
            response = self.client.call("ecs", "RunInstances", params)
            instance_ids = response.get("InstanceIdSets", {}).get("InstanceIdSet", [])
            if len(instance_ids) != 1:
                raise CloudExperimentError(f"RunInstances for {role} returned an unexpected instance set")
            resources["instances"][role] = {"instance_id": str(instance_ids[0])}
            self._save_state(state)
        self._wait_for_instances(state, "Running", timeout_s=900)
        self._refresh_instance_addresses(state)
        if not resources.get("eip") and not resources.get("public_ip"):
            try:
                eip = self.client.call(
                    "vpc",
                    "AllocateEipAddress",
                    {
                        "RegionId": self.region,
                        "Bandwidth": 10,
                        "InternetChargeType": "PayByTraffic",
                        "Name": self._name("eip"),
                        "ClientToken": self._client_token("eip"),
                        **common_tags,
                    },
                )
            except CloudExperimentError as exc:
                if "Forbidden.RAM" not in str(exc):
                    raise
                if not state.get("instance_public_bandwidth_configured"):
                    self.client.call(
                        "ecs",
                        "ModifyInstanceNetworkSpec",
                        {
                            "RegionId": self.region,
                            "InstanceId": resources["instances"]["load"]["instance_id"],
                            "InternetMaxBandwidthOut": 10,
                            "InternetMaxBandwidthIn": 10,
                            "NetworkChargeType": "PayByTraffic",
                            "ClientToken": self._client_token("public-bandwidth"),
                        },
                    )
                    state["instance_public_bandwidth_configured"] = True
                    self._save_state(state)
                allocated = self.client.call(
                    "ecs",
                    "AllocatePublicIpAddress",
                    {
                        "RegionId": self.region,
                        "InstanceId": resources["instances"]["load"]["instance_id"],
                    },
                )
                resources["public_ip"] = {
                    "address": str(allocated["IpAddress"]),
                    "allocation": "ecs-instance-public-ip",
                    "eip_permission_denied": True,
                    "bandwidth_configured": True,
                }
                self._save_state(state)
            else:
                resources["eip"] = {
                    "allocation_id": str(eip["AllocationId"]),
                    "address": str(eip.get("EipAddress", "")),
                }
                self._save_state(state)
        if resources.get("eip") and not resources["eip"].get("associated"):
            self.client.call(
                "vpc",
                "AssociateEipAddress",
                {
                    "RegionId": self.region,
                    "AllocationId": resources["eip"]["allocation_id"],
                    "InstanceId": resources["instances"]["load"]["instance_id"],
                    "InstanceType": "EcsInstance",
                    "ClientToken": self._client_token("eip-association"),
                },
            )
            resources["eip"]["associated"] = True
            self._save_state(state)
        if resources.get("public_ip") and not resources["public_ip"].get("bandwidth_configured"):
            self.client.call(
                "ecs",
                "ModifyInstanceNetworkSpec",
                {
                    "RegionId": self.region,
                    "InstanceId": resources["instances"]["load"]["instance_id"],
                    "InternetMaxBandwidthOut": 10,
                    "InternetMaxBandwidthIn": 10,
                    "NetworkChargeType": "PayByTraffic",
                    "ClientToken": self._client_token("public-bandwidth"),
                },
            )
            resources["public_ip"]["bandwidth_configured"] = True
            self._save_state(state)
        self._ensure_management_ssh(state, admin_cidr)
        state["status"] = "provisioned"
        self._save_state(state)
        return state

    def diagnose(self) -> dict[str, Any]:
        state = self._load_state()
        self._refresh_instance_addresses(state)
        key = self.paths.runtime / "id_ed25519"
        load_address, load_port = self._management_endpoint(state)
        checks: dict[str, Any] = {}
        checks["load"] = self._ssh(
            load_address,
            key,
            "set -eu; uname -a; df -Pk /; command -v systemctl; date -u +%FT%TZ",
            port=load_port,
        )
        remote_stage = "/opt/intent-gateway/stage"
        self._ssh_required(
            load_address, key, f"mkdir -p {remote_stage}; chmod 700 {remote_stage}", port=load_port
        )
        self._scp_required(key, f"root@{load_address}:{remote_stage}/relay-key", key, port=load_port)
        self._ssh_required(load_address, key, f"chmod 600 {remote_stage}/relay-key", port=load_port)
        try:
            for role, item in state["resources"]["instances"].items():
                if role == "load":
                    continue
                checks[role] = self._ssh_via_load(
                    item["private_ip"],
                    key,
                    "set -eu; hostname; df -Pk /; date -u +%FT%TZ",
                    load_host=load_address,
                    load_port=load_port,
                )
        finally:
            self._ssh(load_address, key, f"rm -f {remote_stage}/relay-key", port=load_port)
        result = {
            "schema_version": "intent-gateway.cloud-diagnose.v1",
            "generated_at_utc": utc_now().isoformat(),
            "run_id": self.run_id,
            "roles_checked": sorted(checks),
            "passed": all(item["exit_code"] == 0 for item in checks.values()),
            "checks": checks,
        }
        destination = self.paths.artifact / "diagnose.json"
        destination.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if not result["passed"]:
            raise CloudExperimentError("one or more cloud diagnostic checks failed")
        state["status"] = "diagnosed"
        self._save_state(state)
        return result

    def stage(self) -> dict[str, Any]:
        """Build once, upload once, and relay the digest-addressed runtime over the VPC."""

        state = self._load_state()
        if state.get("status") not in {
            "diagnosed",
            "staged",
            "smoke-passed",
            "running",
            "performance-complete",
            "performance-failed",
        }:
            raise CloudExperimentError("diagnose must pass before stage")
        self._refresh_instance_addresses(state)
        role_ips = {
            role: str(item["private_ip"])
            for role, item in state["resources"]["instances"].items()
        }
        if set(role_ips) != set(ROLES):
            raise CloudExperimentError("stage requires all eight role addresses")
        identity_manifest = write_cloud_identities(self.paths.runtime, role_ips)
        self._generate_qbft(role_ips)
        source_bundle, source_sha, role_bundles = self._prepare_load_build_bundle(
            role_ips, identity_manifest
        )
        load_public, load_port = self._renew_management_endpoint(state)
        key = self.paths.runtime / "id_ed25519"
        remote_stage = "/opt/intent-gateway/stage"
        self._ssh_idempotent_required(
            state,
            load_public,
            load_port,
            key,
            f"mkdir -p {remote_stage}; chmod 700 {remote_stage}",
        )
        bundle_sha, image_ids = self._build_runtime_on_load(
            source_bundle,
            source_sha,
            state,
            key,
            load_public,
            load_port,
        )
        install_script = self.root / "deploy" / "cloud" / "install-runtime.sh"
        self._scp_management(
            install_script,
            f"root@{load_public}:{remote_stage}/install-runtime.sh",
            key,
            state,
            port=load_port,
        )
        self._scp_management(
            key, f"root@{load_public}:{remote_stage}/relay-key", key, state, port=load_port
        )
        self._ssh_idempotent_required(
            state,
            load_public,
            load_port,
            key,
            f"chmod 700 {remote_stage}/install-runtime.sh; chmod 600 {remote_stage}/relay-key; "
            f"{remote_stage}/install-runtime.sh {bundle_sha}",
        )
        load_secret, load_secret_sha = role_bundles["load"]
        self._scp_management(
            load_secret,
            f"root@{load_public}:{remote_stage}/role-secrets-load.tar.gz",
            key,
            state,
            port=load_port,
        )
        self._ssh_idempotent_required(
            state,
            load_public,
            load_port,
            key,
            f"echo '{load_secret_sha}  {remote_stage}/role-secrets-load.tar.gz' | sha256sum -c -; "
            f"tar -xzf {remote_stage}/role-secrets-load.tar.gz -C /opt/intent-gateway/runtime; "
            "find /opt/intent-gateway/runtime/identities -type f \\( -name '*.key.pem' "
            "-o -name '*.ethereum-key' -o -name '*.password' \\) -exec chmod 600 {} +; "
            f"rm -f {remote_stage}/role-secrets-load.tar.gz",
        )
        node_checks: dict[str, dict[str, Any]] = {"load": {"bundle_sha256": bundle_sha, "passed": True}}
        for role in ROLES:
            if role == "load":
                continue
            load_public, load_port = self._renew_management_endpoint(state)
            address = role_ips[role]
            role_secret, role_secret_sha = role_bundles[role]
            remote_secret = f"{remote_stage}/role-secrets-{role}.tar.gz"
            self._scp_management(
                role_secret, f"root@{load_public}:{remote_secret}", key, state, port=load_port
            )
            relay = (
                "set -eu; "
                f"sshopt='-i {remote_stage}/relay-key -o BatchMode=yes -o StrictHostKeyChecking=no "
                f"-o UserKnownHostsFile={remote_stage}/known_hosts -o LogLevel=ERROR'; "
                f"ssh $sshopt root@{address} 'mkdir -p {remote_stage}; chmod 700 {remote_stage}'; "
                f"scp $sshopt {remote_stage}/runtime-bundle.tar.gz root@{address}:{remote_stage}/runtime-bundle.tar.gz; "
                f"scp $sshopt {remote_stage}/install-runtime.sh root@{address}:{remote_stage}/install-runtime.sh; "
                f"scp $sshopt {remote_secret} root@{address}:{remote_secret}; "
                f"ssh $sshopt root@{address} 'chmod 700 {remote_stage}/install-runtime.sh; "
                f"{remote_stage}/install-runtime.sh {bundle_sha}; "
                f"echo \"{role_secret_sha}  {remote_secret}\" | sha256sum -c -; "
                f"tar -xzf {remote_secret} -C /opt/intent-gateway/runtime; "
                "find /opt/intent-gateway/runtime/identities -type f \\( -name \"*.key.pem\" "
                "-o -name \"*.ethereum-key\" -o -name \"*.password\" \\) -exec chmod 600 {} +; "
                f"find /opt/intent-gateway/runtime/qbft -type f -name key -exec chmod 600 {{}} +; "
                f"rm -f {remote_secret}'; "
                f"rm -f {remote_secret}"
            )
            check: dict[str, Any] = {"exit_code": 255, "stdout": "", "stderr": "not launched"}
            for relay_attempt in range(1, 4):
                if relay_attempt > 1:
                    load_public, load_port = self._renew_management_endpoint(state)
                check = self._ssh(load_public, key, relay, port=load_port, timeout_s=180)
                if check["exit_code"] == 0:
                    break
                time.sleep(2)
            node_checks[role] = {
                "bundle_sha256": bundle_sha,
                "passed": check["exit_code"] == 0,
                "stdout_tail": check["stdout"][-1000:],
                "stderr_tail": check["stderr"][-1000:],
            }
            if check["exit_code"] != 0:
                (self.paths.runtime / "stage-last-error.json").write_text(
                    json.dumps(
                        {
                            "role": role,
                            "exit_code": check["exit_code"],
                            "stdout_tail": check["stdout"][-4000:],
                            "stderr_tail": check["stderr"][-4000:],
                        },
                        indent=2,
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                raise CloudExperimentError(f"runtime staging failed on {role}")
        private_file_checks: dict[str, list[str]] = {}
        expected_private = self._expected_private_files()
        for role in ROLES:
            address = role_ips[role]
            check: dict[str, Any] = {"exit_code": 255, "stdout": "", "stderr": "not checked"}
            for inventory_attempt in range(3):
                if role != "load" or inventory_attempt:
                    load_public, load_port = self._renew_management_endpoint(state)
                if role == "load":
                    check = self._ssh(
                        load_public,
                        key,
                        self._private_file_inventory_command(),
                        port=load_port,
                    )
                else:
                    check = self._ssh_via_load(
                        address,
                        key,
                        self._private_file_inventory_command(),
                        load_host=load_public,
                        load_port=load_port,
                    )
                if check["exit_code"] == 0:
                    break
                time.sleep(1)
            actual = sorted(line for line in check["stdout"].splitlines() if line)
            private_file_checks[role] = actual
            if check["exit_code"] != 0 or actual != expected_private[role]:
                raise CloudExperimentError(f"private-key placement check failed on {role}")
        self._ssh_idempotent_required(
            state,
            load_public,
            load_port,
            key,
            f"rm -f {remote_stage}/relay-key {remote_stage}/role-secrets-*.tar.gz",
        )
        public_identity = {
            "ca_common_name": identity_manifest["ca_common_name"],
            "ca_fingerprint": identity_manifest["ca_fingerprint"],
            "certificates": identity_manifest["certificates"],
            "ethereum": identity_manifest["ethereum"],
        }
        result = {
            "schema_version": "intent-gateway.cloud-stage.v1",
            "generated_at_utc": utc_now().isoformat(),
            "run_id": self.run_id,
            "bundle_sha256": bundle_sha,
            "image_ids": image_ids,
            "identity_public": public_identity,
            "nodes": node_checks,
            "private_key_placement": {
                role: {"file_count": len(paths), "passed": paths == expected_private[role]}
                for role, paths in private_file_checks.items()
            },
            "private_material_published": False,
            "passed": len(node_checks) == len(ROLES) and all(item["passed"] for item in node_checks.values()),
        }
        destination = self.paths.artifact / "stage-report.json"
        encoded_result = json.dumps(result, indent=2, sort_keys=True) + "\n"
        destination.write_text(encoded_result, encoding="utf-8")
        history = self.paths.artifact / "stage-reports"
        history.mkdir(parents=True, exist_ok=True)
        historical_report = history / f"{bundle_sha}.json"
        if not historical_report.exists():
            historical_report.write_text(encoded_result, encoding="utf-8")
        state["status"] = "staged"
        state["bundle_sha256"] = bundle_sha
        self._save_state(state)
        return result

    def smoke(self) -> dict[str, Any]:
        """Start all independent roles and require a two-protocol, finalized mTLS close loop."""

        state = self._load_state()
        if state.get("status") not in {"staged", "smoke-passed", "running"}:
            raise CloudExperimentError("stage must pass before smoke")
        self._refresh_instance_addresses(state)
        role_ips = {
            role: str(item["private_ip"])
            for role, item in state["resources"]["instances"].items()
        }
        load_host, load_port = self._renew_management_endpoint(state)
        key = self.paths.runtime / "id_ed25519"
        remote_stage = "/opt/intent-gateway/stage"
        self._ssh_required(load_host, key, f"mkdir -p {remote_stage}; chmod 700 {remote_stage}", port=load_port)
        self._scp_required(key, f"root@{load_host}:{remote_stage}/relay-key", key, port=load_port)
        self._ssh_required(load_host, key, f"chmod 600 {remote_stage}/relay-key", port=load_port)
        bundle_token = str(state.get("bundle_sha256", "unknown"))[:12]
        try:
            validator_launches: dict[str, dict[str, Any]] = {}
            for role in ROLES[:4]:
                command = (
                    "mkdir -p /opt/intent-gateway/state/besu; "
                    "docker rm -f intent-qbft >/dev/null 2>&1 || true; "
                    "exec docker run --rm --name intent-qbft --network host --user 0 --entrypoint sh "
                    "-e 'BESU_OPTS=-Xms512m -Xmx1536m -XX:MaxDirectMemorySize=256m' "
                    "-v /opt/intent-gateway/runtime/qbft:/network:ro "
                    "-v /opt/intent-gateway/state/besu:/opt/besu/data "
                    "hyperledger/besu:24.12.2 -c \""
                    f"cp /network/{role}/key /tmp/node-key; chmod 600 /tmp/node-key; "
                    "exec /opt/besu/bin/besu --genesis-file=/network/genesis.json "
                    "--data-path=/opt/besu/data --node-private-key-file=/tmp/node-key "
                    "--static-nodes-file=/network/static-nodes.json --discovery-enabled=false "
                    f"--p2p-host={role_ips[role]} --p2p-port=30303 --min-gas-price=0 "
                    "--sync-mode=FULL --sync-min-peers=1 --data-storage-format=FOREST "
                    "--rpc-http-enabled=true --rpc-http-host=0.0.0.0 --rpc-http-port=8545 "
                    "--rpc-http-api=ETH,NET,WEB3,QBFT --host-allowlist=* --logging=INFO\""
                )
                validator_launches[role] = self._launch_role(
                    state,
                    role,
                    f"smoke-qbft-copykey-{bundle_token}",
                    command,
                    load_host,
                    load_port,
                )
                self._persist_role_launch_command(
                    state, role, "validator-launch-command.sh", command, load_host, load_port
                )
            rpc_urls = [f"http://{role_ips[role]}:8545" for role in ROLES[:4]]
            rpc_probe = "set -eu; " + " ".join(
                f"timeout 3 bash -c '</dev/tcp/{role_ips[role]}/8545';" for role in ROLES[:4]
            )
            self._wait_role_check(
                state,
                "load",
                rpc_probe,
                load_host,
                load_port,
                timeout_s=180,
                description="four QBFT RPC endpoints",
            )

            identities = json.loads((self.paths.runtime / "identity-public.json").read_text(encoding="utf-8"))
            contract_file = self.paths.artifact / "contract.json"
            if contract_file.exists():
                contract = json.loads(contract_file.read_text(encoding="utf-8"))
            else:
                contract_command = " ".join(
                    [
                        "docker run --rm --network host",
                        "-v /opt/intent-gateway/runtime:/runtime:ro",
                        "-v /opt/intent-gateway/state:/state",
                        "--entrypoint python3.10 intent-gateway-cloud:local",
                        "/app/scripts/setup_cloud_contract.py",
                        f"--rpc {rpc_urls[0]}",
                        *(f"--validator-rpc {url}" for url in rpc_urls),
                        "--artifact /app/artifacts/hardhat/contracts/VerifiableReservationGateway.sol/VerifiableReservationGateway.json",
                        "--admin-key /runtime/identities/admin.ethereum-key",
                        f"--gateway-address {identities['ethereum']['gateway-a']['address']}",
                        f"--gateway-address {identities['ethereum']['gateway-b']['address']}",
                        f"--fep-address {identities['ethereum']['fep']['address']}",
                        f"--run-id {self.run_id}",
                        "--output /state/contract.json",
                    ]
                )
                self._ssh_required(load_host, key, contract_command, port=load_port, timeout_s=240)
                contract_raw = self._ssh_required(
                    load_host, key, "cat /opt/intent-gateway/state/contract.json", port=load_port
                )["stdout"]
                contract = json.loads(contract_raw)
            if not contract.get("passed"):
                raise CloudExperimentError("contract deployment did not converge across four validators")
            contract_file.write_text(
                json.dumps(contract, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            contract_address = str(contract["contract_address"])

            service_attempts = self._start_service_roles(
                state,
                role_ips,
                identities,
                contract_address,
                rpc_urls,
                bundle_token,
                load_host,
                load_port,
            )
            self._wait_role_check(
                state,
                "service",
                "docker exec intent-postgres pg_isready -U postgres -d intent_gateway >/dev/null",
                load_host,
                load_port,
                timeout_s=180,
                description="PostgreSQL",
            )
            self._wait_role_check(
                state,
                "gateway-a",
                f"timeout 3 bash -c '</dev/tcp/{role_ips['service']}/9443'",
                load_host,
                load_port,
                timeout_s=180,
                description="Gateway-to-FEP mTLS endpoint",
            )
            gateway_launches = self._start_gateway_roles(
                state,
                role_ips,
                identities,
                contract_address,
                bundle_token,
                load_host,
                load_port,
            )
            gateway_probe = "set -eu; " + " ".join(
                f"timeout 3 bash -c '</dev/tcp/{role_ips[role]}/8443';"
                for role in ("gateway-a", "gateway-b")
            )
            self._wait_role_check(
                state,
                "load",
                gateway_probe,
                load_host,
                load_port,
                timeout_s=180,
                description="two Gateway mTLS endpoints",
            )
            workload_command = " ".join(
                [
                    "docker run --rm --network host",
                    "-v /opt/intent-gateway/runtime:/runtime:ro",
                    "-v /opt/intent-gateway/state:/state",
                    "--entrypoint python3.10 intent-gateway-cloud:local",
                    "/app/scripts/run_cloud_workload.py smoke",
                    f"--run-id {self.run_id}",
                    f"--gateway {role_ips['gateway-a']}",
                    f"--gateway {role_ips['gateway-b']}",
                    *(f"--validator-rpc {url}" for url in rpc_urls),
                    f"--contract {contract_address}",
                    "--contract-artifact /app/artifacts/hardhat/contracts/VerifiableReservationGateway.sol/VerifiableReservationGateway.json",
                    "--ca /runtime/identities/ca.cert.pem",
                    "--cert /runtime/identities/device-alpha.cert.pem",
                    "--key /runtime/identities/device-alpha.key.pem",
                    f"--counter-start {51_000 + int(bundle_token[:8], 16) % 10_000}",
                    "--output /state/smoke-workload.json",
                ]
            )
            workload_attempt = f"smoke-workload-v2-{bundle_token}"
            self._launch_role(
                state,
                "load",
                workload_attempt,
                workload_command,
                load_host,
                load_port,
            )
            workload_attempt_dir = f"/opt/intent-gateway/state/attempts/{workload_attempt}"
            self._wait_role_check(
                state,
                "load",
                f"test -f {workload_attempt_dir}/done",
                load_host,
                load_port,
                timeout_s=240,
                description="supervised smoke workload",
            )
            workload_status = self._remote_role(
                state,
                "load",
                f"cat {workload_attempt_dir}/exit.status",
                load_host,
                load_port,
            )
            if workload_status["exit_code"] != 0 or workload_status["stdout"].strip() != "0":
                raise CloudExperimentError("supervised smoke workload failed")
            workload = json.loads(
                self._ssh_required(
                    load_host, key, "cat /opt/intent-gateway/state/smoke-workload.json", port=load_port
                )["stdout"]
            )
            pg_count_command = (
                "PGPASSWORD=$(cat /opt/intent-gateway/runtime/identities/postgres.password); "
                "docker exec -e PGPASSWORD=\"$PGPASSWORD\" intent-postgres "
                "psql -U postgres -d intent_gateway -Atc "
                "\"SELECT count(*) FROM admissions WHERE state='RECEIPTED'\""
            )
            pg_count = int(
                self._remote_role(
                    state, "service", pg_count_command, load_host, load_port
                )["stdout"].strip()
            )
            modbus_count = int(
                self._remote_role(
                    state,
                    "service",
                    "wc -l < /opt/intent-gateway/state/modbus-events.jsonl",
                    load_host,
                    load_port,
                )["stdout"].strip()
            )
            mqtt_log = f"/opt/intent-gateway/state/attempts/smoke-mqtt-sub-{bundle_token}/stdout.log"
            mqtt_count = int(
                self._remote_role(
                    state,
                    "service",
                    f"test -f {mqtt_log} && wc -l < {mqtt_log}",
                    load_host,
                    load_port,
                )["stdout"].strip()
            )
            result = {
                "schema_version": "intent-gateway.cloud-smoke.v1",
                "generated_at_utc": utc_now().isoformat(),
                "run_id": self.run_id,
                "bundle_sha256": str(state["bundle_sha256"]),
                "workload_attempt": workload_attempt,
                "topology": {"validators": 4, "gateways": 2, "fep": 1, "load": 1},
                "validator_launch_count": len(validator_launches),
                "gateway_launch_count": len(gateway_launches),
                "service_launch_count": len(service_attempts),
                "workload": workload,
                "durability": {
                    "receipted_admission_count": pg_count,
                    "modbus_side_effect_count": modbus_count,
                    "mqtt_observed_command_count": mqtt_count,
                },
                "mtls": {"load_to_gateway": True, "gateway_to_fep": True},
                "private_material_published": False,
                "passed": bool(workload.get("passed"))
                and pg_count >= 2
                and modbus_count >= 1
                and mqtt_count >= 1,
            }
            if not result["passed"]:
                raise CloudExperimentError("cloud smoke evidence did not satisfy all close-loop gates")
            encoded_result = json.dumps(result, indent=2, sort_keys=True) + "\n"
            (self.paths.artifact / "smoke-report.json").write_text(
                encoded_result, encoding="utf-8"
            )
            history = self.paths.artifact / "smoke-reports"
            history.mkdir(parents=True, exist_ok=True)
            historical_report = history / f"{state['bundle_sha256']}.json"
            if not historical_report.exists():
                historical_report.write_text(encoded_result, encoding="utf-8")
            state["status"] = "smoke-passed"
            state["contract_address"] = contract_address
            self._save_state(state)
            return result
        finally:
            self._ssh(
                load_host,
                key,
                f"rm -f {remote_stage}/relay-key",
                port=load_port,
            )

    def _start_service_roles(
        self,
        state: Mapping[str, Any],
        role_ips: Mapping[str, str],
        identities: Mapping[str, Any],
        contract_address: str,
        rpc_urls: Sequence[str],
        bundle_token: str,
        load_host: str,
        load_port: int,
    ) -> dict[str, dict[str, Any]]:
        base = "/opt/intent-gateway"
        launches: dict[str, dict[str, Any]] = {}
        commands = {
            "postgres": (
                f"mkdir -p {base}/state/postgres; docker rm -f intent-postgres >/dev/null 2>&1 || true; "
                f"PGPASSWORD=$(cat {base}/runtime/identities/postgres.password); "
                "exec docker run --rm --name intent-postgres --network host "
                "-e POSTGRES_DB=intent_gateway -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=\"$PGPASSWORD\" "
                f"-v {base}/state/postgres:/var/lib/postgresql/data postgres:16.4-alpine"
            ),
            "mqtt": (
                "docker rm -f intent-mqtt >/dev/null 2>&1 || true; "
                "exec docker run --rm --name intent-mqtt --network host "
                f"-v {base}/runtime/mosquitto.conf:/mosquitto/config/mosquitto.conf:ro "
                "eclipse-mosquitto:2.0.20"
            ),
            "modbus": (
                f"touch {base}/state/modbus-events.jsonl; docker rm -f intent-modbus >/dev/null 2>&1 || true; "
                "exec docker run --rm --name intent-modbus --network host "
                f"-v {base}/state:/state intent-gateway-cloud:local modbus "
                "--host 127.0.0.1 --port 1502 --event-log /state/modbus-events.jsonl"
            ),
        }
        for name, command in commands.items():
            launches[name] = self._launch_role(
                state,
                "service",
                f"smoke-{name}-{bundle_token}",
                command,
                load_host,
                load_port,
            )
        self._wait_role_check(
            state,
            "service",
            "timeout 3 bash -c '</dev/tcp/127.0.0.1/1883' && timeout 3 bash -c '</dev/tcp/127.0.0.1/1502'",
            load_host,
            load_port,
            timeout_s=120,
            description="industrial protocol backends",
        )
        launches["mqtt-subscriber"] = self._launch_role(
            state,
            "service",
            f"smoke-mqtt-sub-{bundle_token}",
            (
                "docker rm -f intent-mqtt-sub >/dev/null 2>&1 || true; "
                "exec docker run --rm --name intent-mqtt-sub --network host "
                "--entrypoint mosquitto_sub eclipse-mosquitto:2.0.20 "
                "-h 127.0.0.1 -p 1883 -t 'maintenance/#' -q 1 -F '%t %p'"
            ),
            load_host,
            load_port,
        )
        self._wait_role_check(
            state,
            "service",
            "docker exec intent-postgres pg_isready -U postgres -d intent_gateway >/dev/null",
            load_host,
            load_port,
            timeout_s=180,
            description="PostgreSQL",
        )
        fep_command = " ".join(
            [
                "docker rm -f intent-fep >/dev/null 2>&1 || true; exec docker run --rm",
                "--name intent-fep --network host",
                f"-v {base}/runtime:/runtime:ro -v {base}/state:/state",
                "intent-gateway-cloud:local fep",
                "--fep-key /runtime/identities/fep.ethereum-key",
                *(f"--validator-rpc {url}" for url in rpc_urls),
                f"--contract {contract_address}",
                "--contract-artifact /app/artifacts/hardhat/contracts/VerifiableReservationGateway.sol/VerifiableReservationGateway.json",
                "--postgres-dsn postgresql://postgres:$(cat /opt/intent-gateway/runtime/identities/postgres.password)@127.0.0.1:5432/intent_gateway",
                "--modbus-host 127.0.0.1 --modbus-port 1502",
                "--mqtt-host 127.0.0.1 --mqtt-port 1883",
                f"--gateway-address {identities['ethereum']['gateway-a']['address']}",
                f"--gateway-address {identities['ethereum']['gateway-b']['address']}",
                "--ca /runtime/identities/ca.cert.pem",
                "--server-cert /runtime/identities/fep.cert.pem",
                "--server-key /runtime/identities/fep.key.pem",
                "--host 0.0.0.0 --port 9443 --fault-control /state/fep-fault.json",
            ]
        )
        launches["fep"] = self._launch_role(
            state,
            "service",
            f"smoke-fep-{bundle_token}",
            fep_command,
            load_host,
            load_port,
        )
        self._persist_role_launch_command(
            state, "service", "fep-launch-command.sh", fep_command, load_host, load_port
        )
        self._wait_role_check(
            state,
            "service",
            "timeout 3 bash -c '</dev/tcp/127.0.0.1/9443'",
            load_host,
            load_port,
            timeout_s=180,
            description="FEP mTLS listener",
        )
        return launches

    def _start_gateway_roles(
        self,
        state: Mapping[str, Any],
        role_ips: Mapping[str, str],
        identities: Mapping[str, Any],
        contract_address: str,
        bundle_token: str,
        load_host: str,
        load_port: int,
    ) -> dict[str, dict[str, Any]]:
        launches: dict[str, dict[str, Any]] = {}
        for index, role in enumerate(("gateway-a", "gateway-b")):
            command = " ".join(
                [
                    f"docker rm -f intent-{role} >/dev/null 2>&1 || true; exec docker run --rm",
                    f"--name intent-{role} --network host",
                    "-v /opt/intent-gateway/runtime:/runtime:ro",
                    "-v /opt/intent-gateway/state:/state",
                    "intent-gateway-cloud:local gateway",
                    f"--gateway-id {role}",
                    f"--gateway-key /runtime/identities/{role}.ethereum-key",
                    f"--rpc http://{role_ips[f'validator-{index + 1}']}:8545",
                    f"--contract {contract_address}",
                    "--contract-artifact /app/artifacts/hardhat/contracts/VerifiableReservationGateway.sol/VerifiableReservationGateway.json",
                    f"--fep-host {role_ips['service']} --fep-port 9443",
                    "--ca /runtime/identities/ca.cert.pem",
                    f"--ingress-cert /runtime/identities/{role}-ingress.cert.pem",
                    f"--ingress-key /runtime/identities/{role}-ingress.key.pem",
                    f"--fep-client-cert /runtime/identities/{role}.cert.pem",
                    f"--fep-client-key /runtime/identities/{role}.key.pem",
                    f"--database /state/{role}.sqlite",
                    "--host 0.0.0.0 --port 8443 --confirmations 1 --lease 20",
                    "--fault-control /state/gateway-fault.json",
                ]
            )
            launches[role] = self._launch_role(
                state,
                role,
                f"smoke-{role}-{bundle_token}",
                command,
                load_host,
                load_port,
            )
            self._persist_role_launch_command(
                state, role, "gateway-launch-command.sh", command, load_host, load_port
            )
        return launches

    def _persist_role_launch_command(
        self,
        state: Mapping[str, Any],
        role: str,
        name: str,
        command: str,
        load_host: str,
        load_port: int,
    ) -> None:
        encoded = base64.b64encode(command.encode("utf-8")).decode("ascii")
        command = (
            f"printf '%s' '{encoded}' | base64 -d > /opt/intent-gateway/state/{name}; "
            f"chmod 700 /opt/intent-gateway/state/{name}"
        )
        result: dict[str, Any] = {"exit_code": 255, "stdout": "", "stderr": "not written"}
        for attempt in range(3):
            if attempt:
                load_host, load_port = self._renew_management_endpoint(state)
            result = self._remote_role(state, role, command, load_host, load_port)
            if result["exit_code"] == 0:
                break
            time.sleep(1)
        if result["exit_code"] != 0:
            raise CloudExperimentError(f"could not persist restart command for {role}")

    def _launch_role(
        self,
        state: Mapping[str, Any],
        role: str,
        attempt: str,
        command: str,
        load_host: str,
        load_port: int,
    ) -> dict[str, Any]:
        launch = (
            "/opt/intent-gateway/runtime/launch-supervisor.sh "
            f"/opt/intent-gateway/state/attempts/{attempt} {shlex.quote(command)}"
        )
        result: dict[str, Any] = {"exit_code": 255, "stdout": "", "stderr": "not launched"}
        for attempt_index in range(3):
            if attempt_index:
                load_host, load_port = self._renew_management_endpoint(state)
            result = self._remote_role(state, role, launch, load_host, load_port)
            if result["exit_code"] == 0:
                break
            time.sleep(1)
        if result["exit_code"] != 0:
            raise CloudExperimentError(f"remote supervisor launch failed for {role}")
        return {"role": role, "attempt": attempt, "launched": True}

    def _remote_role(
        self,
        state: Mapping[str, Any],
        role: str,
        command: str,
        load_host: str,
        load_port: int,
    ) -> dict[str, Any]:
        key = self.paths.runtime / "id_ed25519"
        if role == "load":
            return self._ssh(load_host, key, command, port=load_port)
        private_host = str(state["resources"]["instances"][role]["private_ip"])
        return self._ssh_via_load(
            private_host,
            key,
            command,
            load_host=load_host,
            load_port=load_port,
        )

    def _wait_role_check(
        self,
        state: Mapping[str, Any],
        role: str,
        command: str,
        load_host: str,
        load_port: int,
        *,
        timeout_s: float,
        description: str,
    ) -> None:
        deadline = time.time() + timeout_s
        polls = 0
        while time.time() < deadline:
            if polls and polls % 3 == 0:
                load_host, load_port = self._renew_management_endpoint(state)
            result = self._remote_role(state, role, command, load_host, load_port)
            if result["exit_code"] == 0:
                return
            polls += 1
            time.sleep(2)
        raise CloudExperimentError(f"timed out waiting for {description}")

    def run_performance(self) -> dict[str, Any]:
        state = self._load_state()
        if state.get("status") not in {"smoke-passed", "running"}:
            raise CloudExperimentError("cloud smoke must pass before performance execution")
        self._refresh_instance_addresses(state)
        role_ips = {
            role: str(item["private_ip"])
            for role, item in state["resources"]["instances"].items()
        }
        load_host, load_port = self._renew_management_endpoint(state)
        key = self.paths.runtime / "id_ed25519"
        remote_stage = "/opt/intent-gateway/stage"
        self._scp_management(key, f"root@{load_host}:{remote_stage}/relay-key", key, state, port=load_port)
        self._ssh_required(load_host, key, f"chmod 600 {remote_stage}/relay-key", port=load_port)

        groups = state["resources"]["security_groups"]
        if not state.get("performance_baseline_rules"):
            for port_range in ("1502/1502", "1883/1883", "9444/9444", "10000/10000"):
                self._authorize(groups["service"], "tcp", port_range, source_group=groups["load"])
            state["performance_baseline_rules"] = True
            self._save_state(state)

        fetch_attempt = "/opt/intent-gateway/state/attempts/baseline-image-fetch-v1"
        deadline = time.time() + 1200
        while time.time() < deadline:
            status = self._ssh(
                load_host,
                key,
                f"if [ -f {fetch_attempt}/done ]; then cat {fetch_attempt}/exit.status; else echo running; fi",
                port=load_port,
            )
            value = status["stdout"].strip()
            if status["exit_code"] == 0 and value != "running":
                if value != "0":
                    logs = self._ssh(
                        load_host, key, f"tail -n 80 {fetch_attempt}/stderr.log", port=load_port
                    )["stdout"]
                    raise CloudExperimentError("baseline image fetch failed: " + logs[-3000:])
                break
            load_host, load_port = self._renew_management_endpoint(state)
            time.sleep(10)
        else:
            raise CloudExperimentError("baseline image fetch timed out")

        digest_line = self._ssh_required(
            load_host,
            key,
            "cat /opt/intent-gateway/state/baseline-images.sha256",
            port=load_port,
        )["stdout"].split()[0]
        relay = (
            "set -eu; sshopt='-i /opt/intent-gateway/stage/relay-key -o BatchMode=yes "
            "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/opt/intent-gateway/stage/known_hosts "
            "-o LogLevel=ERROR'; "
            f"scp $sshopt /opt/intent-gateway/state/baseline-images.tar root@{role_ips['service']}:{remote_stage}/baseline-images.tar; "
            f"ssh $sshopt root@{role_ips['service']} 'echo \"{digest_line}  {remote_stage}/baseline-images.tar\" | "
            f"sha256sum -c -; docker load -i {remote_stage}/baseline-images.tar; rm -f {remote_stage}/baseline-images.tar'"
        )
        if state.get("baseline_images_loaded_sha256") != digest_line:
            for attempt in range(3):
                if attempt:
                    load_host, load_port = self._renew_management_endpoint(state)
                result = self._ssh(load_host, key, relay, port=load_port, timeout_s=600)
                if result["exit_code"] == 0:
                    break
            else:
                raise CloudExperimentError("could not distribute baseline images to the service node")
            state["baseline_images_loaded_sha256"] = digest_line
            self._save_state(state)

        bundle_token = str(state["bundle_sha256"])[:12]
        baseline_commands = {
            "modbus-direct": (
                "docker rm -f intent-modbus >/dev/null 2>&1 || true; "
                "exec docker run --rm --name intent-modbus --network host "
                "-v /opt/intent-gateway/state:/state intent-gateway-cloud:local modbus "
                "--host 0.0.0.0 --port 1502 --event-log /state/modbus-events.jsonl"
            ),
            "adapter": (
                "docker rm -f intent-baseline-adapter >/dev/null 2>&1 || true; "
                "exec docker run --rm --name intent-baseline-adapter --network host "
                "--entrypoint python intent-gateway-cloud:local /app/scripts/run_cloud_baseline.py adapter"
            ),
            "postgres-baseline": (
                "docker rm -f intent-postgres-baseline >/dev/null 2>&1 || true; "
                "exec docker run --rm --name intent-postgres-baseline --network host --entrypoint python "
                "-v /opt/intent-gateway/runtime:/runtime:ro "
                "intent-gateway-cloud:local /app/scripts/run_cloud_baseline.py postgres "
                "--postgres-dsn postgresql://postgres:$(cat /opt/intent-gateway/runtime/identities/postgres.password)@127.0.0.1:5432/intent_gateway "
                "--fep-key /runtime/identities/fep.ethereum-key --ca /runtime/identities/ca.cert.pem "
                "--server-cert /runtime/identities/fep.cert.pem --server-key /runtime/identities/fep.key.pem"
            ),
            "opa": (
                "docker rm -f intent-opa >/dev/null 2>&1 || true; "
                "exec docker run --rm --name intent-opa --network host "
                "-v /opt/intent-gateway/runtime/policy.rego:/policy/policy.rego:ro "
                "openpolicyagent/opa:0.69.0-envoy run --server --addr=127.0.0.1:8181 "
                "--set=plugins.envoy_ext_authz_grpc.addr=:9191 "
                "--set=plugins.envoy_ext_authz_grpc.path=envoy/authz/allow /policy/policy.rego"
            ),
            "envoy-copykey": (
                "docker rm -f intent-envoy >/dev/null 2>&1 || true; "
                "exec docker run --rm --name intent-envoy --network host --user 0 --entrypoint sh "
                "-v /opt/intent-gateway/runtime:/runtime:ro "
                "envoyproxy/envoy:v1.31.2 -c 'mkdir -p /tmp/ids; "
                "cp /runtime/identities/ca.cert.pem /runtime/identities/fep.cert.pem "
                "/runtime/identities/fep.key.pem /tmp/ids/; chmod 600 /tmp/ids/fep.key.pem; "
                "sed s#/runtime/identities#/tmp/ids#g /runtime/envoy.yaml >/tmp/envoy.yaml; "
                "exec envoy -c /tmp/envoy.yaml --log-level warning'"
            ),
        }
        launches: list[dict[str, Any]] = []
        for name, command in baseline_commands.items():
            launches.append(
                self._launch_role(
                    state,
                    "service",
                    f"performance-{name}-{bundle_token}",
                    command,
                    load_host,
                    load_port,
                )
            )
        self._wait_role_check(
            state,
            "load",
            "set -eu; "
            + " ".join(
                f"timeout 3 bash -c '</dev/tcp/{role_ips['service']}/{port}';"
                for port in (1502, 1883, 9444, 10000)
            ),
            load_host,
            load_port,
            timeout_s=240,
            description="all performance baseline endpoints",
        )
        attempt = f"formal-performance-v1-{bundle_token}"
        previous_attempt = str(state.get("performance_attempt", ""))
        if previous_attempt and previous_attempt != attempt:
            failed_root = "/opt/intent-gateway/state/failed/performance"
            self._ssh_required(
                load_host,
                key,
                f"set -eu; mkdir -p {failed_root}; "
                "if [ -d /opt/intent-gateway/state/performance ]; then "
                f"test ! -e {failed_root}/{previous_attempt}; "
                f"mv /opt/intent-gateway/state/performance {failed_root}/{previous_attempt}; fi; "
                "mkdir -p /opt/intent-gateway/state/performance",
                port=load_port,
            )
            state.setdefault("failed_performance_attempts", []).append(previous_attempt)
            self._save_state(state)
        master_command = " ".join(
            [
                "exec python3 /opt/intent-gateway/runtime/run_cloud_performance_master.py",
                f"--run-id {self.run_id}",
                f"--service {role_ips['service']}",
                f"--gateway {role_ips['gateway-a']}",
                f"--gateway {role_ips['gateway-b']}",
                *(f"--node {role_ips[role]}" for role in ROLES if role != "load"),
                "--relay-key /opt/intent-gateway/stage/relay-key",
                "--blocks 10 --warmup-seconds 60 --measure-seconds 300",
                "--output /opt/intent-gateway/state/performance",
            ]
        )
        launch = self._launch_role(
            state, "load", attempt, master_command, load_host, load_port
        )
        resource_attempt = f"{attempt}-resources"
        resource_command = " ".join(
            [
                "exec python3 /opt/intent-gateway/runtime/run_cloud_resource_sampler.py",
                f"--run-id {self.run_id}",
                f"--master-attempt /opt/intent-gateway/state/attempts/{attempt}",
                "--relay-key /opt/intent-gateway/stage/relay-key",
                *(
                    f"--node {role}={role_ips[role]}"
                    for role in ROLES
                    if role != "load"
                ),
                "--interval-seconds 60",
                "--output /opt/intent-gateway/state/performance-resource-samples.jsonl",
                "--summary /opt/intent-gateway/state/performance-resource-summary.json",
            ]
        )
        resource_launch = self._launch_role(
            state,
            "load",
            resource_attempt,
            resource_command,
            load_host,
            load_port,
        )
        state["status"] = "running"
        state["performance_attempt"] = attempt
        state["performance_resource_attempt"] = resource_attempt
        state["performance_started_at_utc"] = utc_now().isoformat()
        self._save_state(state)
        result = {
            "schema_version": "intent-gateway.cloud-performance-launch.v1",
            "run_id": self.run_id,
            "attempt": attempt,
            "matrix_cells": 36,
            "blocks_per_cell": 10,
            "warmup_seconds": 60,
            "measure_seconds": 300,
            "baseline_services": len(launches),
            "launched": bool(launch["launched"]),
            "resource_sampler_launched": bool(resource_launch["launched"]),
        }
        (self.paths.artifact / "performance-launch.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return result

    def collect_performance(self) -> dict[str, Any]:
        state = self._load_state()
        attempt = str(state.get("performance_attempt", ""))
        if not attempt:
            raise CloudExperimentError("performance has not been launched")
        load_host, load_port = self._renew_management_endpoint(state)
        key = self.paths.runtime / "id_ed25519"
        remote_attempt = f"/opt/intent-gateway/state/attempts/{attempt}"
        status = self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            f"if [ -f {remote_attempt}/done ]; then printf 'done:'; cat {remote_attempt}/exit.status; else echo running; fi",
        )["stdout"].strip()
        progress_raw = self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            "cat /opt/intent-gateway/state/performance/progress.json 2>/dev/null || echo '{\"cells\":[]}'",
        )["stdout"]
        progress = json.loads(progress_raw)
        completed_blocks_raw = self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            "find /opt/intent-gateway/state/performance -type f "
            "-name 'block-*-summary.json' 2>/dev/null | wc -l",
        )["stdout"].strip()
        result = {
            "schema_version": "intent-gateway.cloud-performance-status.v1",
            "run_id": self.run_id,
            "status": status,
            "completed_cells": len(progress.get("cells", [])),
            "expected_cells": 36,
            "completed_blocks": int(completed_blocks_raw or 0),
            "expected_blocks": 360,
        }
        (self.paths.artifact / "performance-status.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        if status.startswith("done:") and status != "done:0":
            state["status"] = "performance-failed"
            state["performance_failed_at_utc"] = utc_now().isoformat()
            state["performance_failure_status"] = status
            self._save_state(state)
            (self.paths.runtime / f"{attempt}-failure.json").write_text(
                json.dumps(result, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            raise CloudExperimentError("formal performance supervisor failed")
        if status == "done:0":
            resource_attempt = str(state.get("performance_resource_attempt", ""))
            if not resource_attempt:
                raise CloudExperimentError("formal performance resource sampler is absent")
            resource_dir = f"/opt/intent-gateway/state/attempts/{resource_attempt}"
            self._wait_role_check(
                state,
                "load",
                f"test -f {resource_dir}/done",
                load_host,
                load_port,
                timeout_s=180,
                description="performance resource sampler",
            )
            resource_status = self._ssh_idempotent_required(
                state,
                load_host,
                load_port,
                key,
                f"cat {resource_dir}/exit.status",
            )["stdout"].strip()
            if resource_status != "0":
                raise CloudExperimentError("formal performance resource sampler failed")
            collection = self._collect_performance_evidence(
                state, key, load_host, load_port
            )
            self._revoke_performance_baseline_rules(state)
            result["collection"] = collection
            result["baseline_rules_revoked"] = True
            (self.paths.artifact / "performance-status.json").write_text(
                json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            state["status"] = "performance-complete"
            state["performance_completed_at_utc"] = utc_now().isoformat()
            self._save_state(state)
        return result

    def _collect_performance_evidence(
        self,
        state: Mapping[str, Any],
        key: Path,
        load_host: str,
        load_port: int,
    ) -> dict[str, Any]:
        remote_root = "/opt/intent-gateway/state/performance"
        export_root = "/opt/intent-gateway/state/exports"
        prepare = (
            f"set -eu; mkdir -p {export_root}; cd {remote_root}; "
            "find . -type f -name '*.jsonl.gz' -print0 | sort -z | "
            "while IFS= read -r -d '' name; do "
            "printf '%s\\t%s\\t%s\\n' \"$(sha256sum \"$name\" | awk '{print $1}')\" "
            "\"$(stat -c %s \"$name\")\" \"$name\"; done > "
            f"{export_root}/performance-raw-manifest.tsv; "
            f"tar --exclude='*.jsonl.gz' -czf {export_root}/performance-summaries.tar.gz ."
        )
        self._ssh_required(load_host, key, prepare, port=load_port, timeout_s=600)
        downloads = self.paths.runtime / "downloads"
        downloads.mkdir(parents=True, exist_ok=True)
        manifest_path = downloads / "performance-raw-manifest.tsv"
        summary_archive = downloads / "performance-summaries.tar.gz"
        self._download_management_file(
            f"{export_root}/performance-raw-manifest.tsv",
            manifest_path,
            state,
            key,
            load_host,
            load_port,
        )
        self._download_management_file(
            f"{export_root}/performance-summaries.tar.gz",
            summary_archive,
            state,
            key,
            load_host,
            load_port,
        )
        summary_destination = self.paths.artifact / "performance"
        summary_destination.mkdir(parents=True, exist_ok=True)
        with tarfile.open(summary_archive, "r:gz") as archive:
            for member in archive.getmembers():
                relative = Path(member.name)
                if (
                    relative.is_absolute()
                    or ".." in relative.parts
                    or not (member.isfile() or member.isdir())
                ):
                    raise CloudExperimentError("performance summary archive contains an unsafe path")
            for member in archive.getmembers():
                archive.extract(member, summary_destination)
        raw_destination = self.paths.artifact / "raw" / "performance"
        raw_destination.mkdir(parents=True, exist_ok=True)
        entries: list[tuple[str, int, str]] = []
        for line in manifest_path.read_text(encoding="utf-8").splitlines():
            digest, size, relative = line.split("\t", 2)
            normalized = relative.removeprefix("./")
            path = Path(normalized)
            if path.is_absolute() or ".." in path.parts or not normalized.endswith(".jsonl.gz"):
                raise CloudExperimentError("performance raw manifest contains an unsafe path")
            entries.append((digest, int(size), normalized))
        expected_raw = {
            f"{configuration}/{profile}/c{concurrency}/block-{block:02d}.jsonl.gz"
            for configuration in ("direct", "envoy-opa", "postgres", "qbft")
            for profile in ("native", "rtt20", "rtt50-loss")
            for concurrency in (1, 8, 32)
            for block in range(10)
        }
        if len(entries) != 360 or {relative for _, _, relative in entries} != expected_raw:
            raise CloudExperimentError("performance raw manifest is not the exact 36-cell matrix")
        completion_path = summary_destination / "done.json"
        completion = json.loads(completion_path.read_text(encoding="utf-8"))
        completed_cells = list(completion.get("cells", []))
        completed_matrix = {
            (
                str(item.get("configuration")),
                str(item.get("network_profile")),
                int(item.get("concurrency", 0)),
            )
            for item in completed_cells
        }
        expected_matrix = {
            (configuration, profile, concurrency)
            for configuration in ("direct", "envoy-opa", "postgres", "qbft")
            for profile in ("native", "rtt20", "rtt50-loss")
            for concurrency in (1, 8, 32)
        }
        if (
            completion.get("run_id") != self.run_id
            or not completion.get("passed")
            or len(completed_cells) != 36
            or completed_matrix != expected_matrix
            or any(int(item.get("exit_code", -1)) != 0 for item in completed_cells)
        ):
            raise CloudExperimentError("performance master completion evidence failed")
        total_bytes = 0
        for digest, size, relative in entries:
            destination = raw_destination / relative
            if not (
                destination.exists()
                and destination.stat().st_size == size
                and sha256_file(destination) == digest
            ):
                self._download_management_file(
                    f"{remote_root}/{relative}",
                    destination,
                    state,
                    key,
                    load_host,
                    load_port,
                )
            if destination.stat().st_size != size or sha256_file(destination) != digest:
                raise CloudExperimentError(f"downloaded performance raw file failed SHA-256: {relative}")
            total_bytes += size
        artifact_manifest = self.paths.artifact / "performance-raw-manifest.tsv"
        shutil.copy2(manifest_path, artifact_manifest)
        resource_samples = self.paths.artifact / "performance-resource-samples.jsonl"
        resource_summary = self.paths.artifact / "performance-resource-summary.json"
        self._download_management_file(
            "/opt/intent-gateway/state/performance-resource-samples.jsonl",
            resource_samples,
            state,
            key,
            load_host,
            load_port,
        )
        self._download_management_file(
            "/opt/intent-gateway/state/performance-resource-summary.json",
            resource_summary,
            state,
            key,
            load_host,
            load_port,
        )
        resource_value = json.loads(resource_summary.read_text(encoding="utf-8"))
        if (
            resource_value.get("run_id") != self.run_id
            or not resource_value.get("passed")
            or int(resource_value.get("samples", 0)) < 1_000
        ):
            raise CloudExperimentError("performance resource sampling evidence is incomplete")
        resource_samples_expected = int(resource_value["samples"])
        maximum_unavailable = math.floor(resource_samples_expected * 0.05)
        unavailable = resource_value.get("unavailable_samples_by_role", {})
        if set(unavailable) != set(ROLES) or any(
            int(unavailable[role]) > maximum_unavailable for role in ROLES
        ):
            raise CloudExperimentError("performance resource availability is below 95%")
        resource_rows = 0
        expected_roles = set(ROLES)
        with resource_samples.open(encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, 1):
                value = json.loads(line)
                if (
                    value.get("run_id") != self.run_id
                    or int(value.get("sample", -1)) != line_number - 1
                    or set(value.get("roles", {})) != expected_roles
                ):
                    raise CloudExperimentError("performance resource sample metadata mismatch")
                resource_rows += 1
        if resource_rows != int(resource_value["samples"]):
            raise CloudExperimentError("performance resource sample row count mismatch")
        performance_environment = {
            "schema_version": "intent-gateway.cloud-performance-environment.v1",
            "run_id": self.run_id,
            "bundle_sha256": state["bundle_sha256"],
            "attempt": state.get("performance_attempt"),
            "resource_attempt": state.get("performance_resource_attempt"),
            "matrix_cells": 36,
            "blocks_per_cell": 10,
            "warmup_seconds": 60,
            "measure_seconds": 300,
            "network_profiles": ["native", "rtt20", "rtt50-loss"],
        }
        (self.paths.artifact / "performance-environment.json").write_text(
            json.dumps(performance_environment, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return {
            "raw_file_count": len(entries),
            "raw_bytes": total_bytes,
            "summaries_sha256": sha256_file(summary_archive),
            "raw_manifest_sha256": sha256_file(artifact_manifest),
            "resource_samples": resource_rows,
            "resource_samples_sha256": sha256_file(resource_samples),
            "resource_summary_sha256": sha256_file(resource_summary),
            "verified": True,
        }

    def run_faults(self) -> dict[str, Any]:
        state = self._load_state()
        performance_attempt = str(state.get("performance_attempt", ""))
        if not performance_attempt:
            raise CloudExperimentError("formal performance has not been launched")
        self._refresh_instance_addresses(state)
        role_ips = {
            role: str(item["private_ip"])
            for role, item in state["resources"]["instances"].items()
        }
        load_host, load_port = self._renew_management_endpoint(state)
        key = self.paths.runtime / "id_ed25519"
        performance_status = self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            f"cat /opt/intent-gateway/state/attempts/{performance_attempt}/exit.status 2>/dev/null || echo running",
        )["stdout"].strip()
        if performance_status != "0":
            raise CloudExperimentError("formal performance must complete successfully before fault execution")
        if state.get("status") != "smoke-passed":
            raise CloudExperimentError("the current staged bundle must pass smoke before fault execution")
        remote_stage = "/opt/intent-gateway/stage"
        self._scp_management(key, f"root@{load_host}:{remote_stage}/relay-key", key, state, port=load_port)
        self._ssh_required(load_host, key, f"chmod 600 {remote_stage}/relay-key", port=load_port)
        counter_epoch = len(state.get("failed_fault_attempts", []))
        recovered_race = state.get("recovered_race")
        race_arguments: list[str] = []
        if isinstance(recovered_race, dict):
            race_arguments = [
                f"--race-evidence {shlex.quote(str(recovered_race['remote_client_path']))}",
                f"--race-evidence-sha256 {recovered_race['client_sha256']}",
                f"--race-validation-sha256 {recovered_race['validation_sha256']}",
                f"--race-source-attempt {recovered_race['attempt']}",
                f"--race-source-bundle-sha256 {recovered_race['bundle_sha256']}",
                f"--race-counter-epoch {int(recovered_race['counter_epoch'])}",
                f"--race-admissions {int(recovered_race['admissions'])}",
                f"--race-backend-effects {int(recovered_race['backend_effects'])}",
            ]
        command = " ".join(
            [
                "exec python3 /opt/intent-gateway/runtime/run_cloud_faults_master.py",
                f"--run-id {self.run_id}",
                f"--service {role_ips['service']}",
                *(f"--gateway {role_ips[role]}" for role in ("gateway-a", "gateway-b")),
                *(f"--validator {role_ips[role]}" for role in ROLES[:4]),
                f"--contract {state['contract_address']}",
                f"--relay-key {remote_stage}/relay-key",
                f"--counter-epoch {counter_epoch}",
                *race_arguments,
                "--output /opt/intent-gateway/state/faults",
            ]
        )
        bundle_token = str(state["bundle_sha256"])[:12]
        attempt = f"formal-faults-v1-{bundle_token}"
        launch = self._launch_role(state, "load", attempt, command, load_host, load_port)
        state["status"] = "faults-running"
        state["faults_attempt"] = attempt
        state["faults_counter_epoch"] = counter_epoch
        state["faults_started_at_utc"] = utc_now().isoformat()
        self._save_state(state)
        result = {
            "schema_version": "intent-gateway.cloud-faults-launch.v1",
            "run_id": self.run_id,
            "attempt": attempt,
            "race_operation_count": 1000,
            "fault_case_count": 8,
            "repetitions_per_case": 30,
            "counter_epoch": counter_epoch,
            "recovered_race": bool(recovered_race),
            "launched": bool(launch["launched"]),
        }
        (self.paths.artifact / "faults-launch.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return result

    def recover_fault_race(self) -> dict[str, Any]:
        """Validate and preserve a completed race whose outer client timed out."""

        state = self._load_state()
        if state.get("status") != "faults-running":
            raise CloudExperimentError("race recovery requires a faults-running lifecycle state")
        attempt = str(state.get("faults_attempt", ""))
        if not re.fullmatch(r"formal-faults-v1-[a-f0-9]{12}", attempt):
            raise CloudExperimentError("race recovery refused an unexpected attempt identifier")
        if int(state.get("faults_counter_epoch", -1)) < 0:
            raise CloudExperimentError("race recovery requires a recorded counter epoch")
        load_host, load_port = self._renew_management_endpoint(state)
        key = self.paths.runtime / "id_ed25519"
        remote_attempt = f"/opt/intent-gateway/state/attempts/{attempt}"
        remote_faults = "/opt/intent-gateway/state/faults"
        status_payload = self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            f"set -eu; test -f {shlex.quote(remote_attempt + '/done')}; "
            f"printf 'status='; cat {shlex.quote(remote_attempt + '/exit.status')}; "
            "printf 'race='; python3 -c \"import json; "
            "print(json.load(open('/opt/intent-gateway/state/faults/race-progress.json'))"
            "['completed_operations'])\"; "
            "printf 'faults='; python3 -c \"import json, pathlib; "
            "p=pathlib.Path('/opt/intent-gateway/state/faults/fault-progress.json'); "
            "print(json.load(p.open()).get('completed_trials',0) if p.exists() else 0)\"",
        )["stdout"].splitlines()
        fields = dict(line.split("=", 1) for line in status_payload if "=" in line)
        if fields != {"status": "1", "race": "1000", "faults": "0"}:
            raise CloudExperimentError("failed attempt is not an exactly completed race-only execution")

        client_path = self.paths.runtime / f"recovered-race-{attempt}.json"
        remote_client = f"{remote_faults}/tmp/client-00001.json"
        self._download_management_file(
            remote_client,
            client_path,
            state,
            key,
            load_host,
            load_port,
        )
        client = json.loads(client_path.read_text(encoding="utf-8"))
        results = list(client.get("results", []))
        counter_epoch = int(state["faults_counter_epoch"])
        first_counter = counter_epoch * 100_000_000_000 + 31_000_000_000
        if (
            client.get("run_id") != self.run_id
            or int(client.get("operations", 0)) != 1000
            or not client.get("passed")
            or int(client.get("response_violations", -1)) != 0
            or len(results) != 1000
            or {int(item.get("counter", -1)) for item in results}
            != set(range(first_counter, first_counter + 1000))
            or len({str(item.get("operation_key", "")) for item in results}) != 1000
            or any(int(item.get("executed_responses", 0)) not in {1, 2} for item in results)
        ):
            raise CloudExperimentError("completed race client evidence failed strict validation")

        started = datetime.fromisoformat(str(state["faults_started_at_utc"]))
        started_epoch = started.timestamp()
        started_ns = int(started_epoch * 1_000_000_000)
        service_ip = str(state["resources"]["instances"]["service"]["private_ip"])
        sql = (
            "SELECT count(*),count(*) FILTER (WHERE state='RECEIPTED'),"
            "count(*) FILTER (WHERE state<>'RECEIPTED'),min(created_at),max(created_at) "
            f"FROM admissions WHERE created_at >= {started_epoch!r}"
        )
        event_program = (
            f"import sys,json; s={started_ns}; "
            "a=[json.loads(x) for x in sys.stdin if x.strip()]; "
            "b=[x for x in a if int(x['timestamp_ns'])>=s]; "
            "print(str(len(b))+'|'+str(min([int(x['timestamp_ns']) for x in b],default=0))"
            "+'|'+str(max([int(x['timestamp_ns']) for x in b],default=0)))"
        )
        verification_command = (
            "PGPASSWORD=$(cat /opt/intent-gateway/runtime/identities/postgres.password); "
            "docker exec -e PGPASSWORD=\"$PGPASSWORD\" intent-postgres psql -U postgres "
            f"-d intent_gateway -At -F '|' -c {shlex.quote(sql)}; "
            "tail -n 1200 /opt/intent-gateway/state/modbus-events.jsonl | "
            f"python3 -c {shlex.quote(event_program)}"
        )
        verified = self._ssh_via_load(
            service_ip,
            key,
            verification_command,
            load_host=load_host,
            load_port=load_port,
        )
        if verified["exit_code"] != 0:
            raise CloudExperimentError("race durability verification failed on the service node")
        lines = verified["stdout"].strip().splitlines()
        if len(lines) != 2:
            raise CloudExperimentError("race durability verification returned an invalid schema")
        admissions, receipted, non_receipted, created_min, created_max = lines[0].split("|")
        backend_effects, event_min_ns, event_max_ns = lines[1].split("|")
        if (int(admissions), int(receipted), int(non_receipted), int(backend_effects)) != (
            1000,
            1000,
            0,
            1000,
        ):
            raise CloudExperimentError("completed race does not have exactly 1000 durable effects")

        client_sha = sha256_file(client_path)
        recovered_root = f"/opt/intent-gateway/state/recovered-race/{attempt}"
        stable_client = f"{recovered_root}/client.json"
        self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            "set -eu; "
            f"mkdir -p {shlex.quote(recovered_root)}; "
            f"if [ ! -f {shlex.quote(stable_client)} ]; then "
            f"cp {shlex.quote(remote_client)} {shlex.quote(stable_client)}; fi; "
            f"echo '{client_sha}  {stable_client}' | sha256sum -c -",
        )
        recovery = {
            "schema_version": "intent-gateway.cloud-race-recovery.v1",
            "run_id": self.run_id,
            "attempt": attempt,
            "bundle_sha256": str(state["bundle_sha256"]),
            "counter_epoch": counter_epoch,
            "client_sha256": client_sha,
            "client_operations": 1000,
            "unique_operation_keys": 1000,
            "client_response_violations": 0,
            "admissions": int(admissions),
            "receipted": int(receipted),
            "non_receipted": int(non_receipted),
            "backend_effects": int(backend_effects),
            "window_started_at_utc": started.isoformat(),
            "admission_created_min": float(created_min),
            "admission_created_max": float(created_max),
            "backend_event_min_ns": int(event_min_ns),
            "backend_event_max_ns": int(event_max_ns),
            "passed": True,
        }
        recovery_root = self.paths.artifact / "recovery"
        recovery_root.mkdir(parents=True, exist_ok=True)
        recovery_relative = f"recovery/race-{attempt}.json"
        recovery_path = self.paths.artifact / recovery_relative
        recovery_path.write_text(
            json.dumps(recovery, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        validation_sha = sha256_file(recovery_path)

        failed_root = "/opt/intent-gateway/state/failed-faults"
        archived = f"{failed_root}/{attempt}"
        self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            "set -eu; "
            f"mkdir -p {shlex.quote(failed_root)}; "
            f"if [ -d {shlex.quote(remote_faults)} ] && [ ! -e {shlex.quote(archived)} ]; then "
            f"mv {shlex.quote(remote_faults)} {shlex.quote(archived)}; fi; "
            f"mkdir -p {shlex.quote(remote_faults)}",
        )
        failures = list(state.get("failed_fault_attempts", []))
        failures.append(
            {
                "attempt": attempt,
                "exit_status": 1,
                "archived_at_utc": utc_now().isoformat(),
                "race_recovered": True,
            }
        )
        state["failed_fault_attempts"] = failures
        state["recovered_race"] = {
            **recovery,
            "validation_sha256": validation_sha,
            "recovery_report": recovery_relative,
            "remote_client_path": stable_client,
        }
        state["status"] = "performance-complete"
        state.pop("faults_attempt", None)
        state.pop("faults_started_at_utc", None)
        self._save_state(state)
        for name in ("faults-launch.json", "faults-status.json"):
            path = self.paths.artifact / name
            if path.exists():
                shutil.move(str(path), str(recovery_root / f"{attempt}-{name}"))
        return {**recovery, "validation_sha256": validation_sha, "next_state": "performance-complete"}

    def retry_faults(self) -> dict[str, Any]:
        """Archive one completed failed fault attempt and resume from staging.

        The operator invokes this only after diagnosing and stopping the exact
        remote attempt.  The remote move is idempotent so an SSH transport loss
        cannot discard the failed evidence or move a later attempt.
        """

        state = self._load_state()
        if state.get("status") != "faults-running":
            raise CloudExperimentError("fault retry requires a faults-running lifecycle state")
        attempt = str(state.get("faults_attempt", ""))
        if not re.fullmatch(r"formal-faults-v1-[a-f0-9]{12}", attempt):
            raise CloudExperimentError("fault retry refused an unexpected attempt identifier")
        load_host, load_port = self._renew_management_endpoint(state)
        key = self.paths.runtime / "id_ed25519"
        remote_attempt = f"/opt/intent-gateway/state/attempts/{attempt}"
        status = self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            f"test -f {shlex.quote(remote_attempt + '/done')} && "
            f"cat {shlex.quote(remote_attempt + '/exit.status')}",
        )["stdout"].strip()
        if not status or status == "0" or not re.fullmatch(r"[1-9][0-9]*", status):
            raise CloudExperimentError("fault retry requires a completed nonzero supervisor status")

        failed_root = "/opt/intent-gateway/state/failed-faults"
        fault_root = "/opt/intent-gateway/state/faults"
        archived = f"{failed_root}/{attempt}"
        self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            "set -eu; "
            f"mkdir -p {shlex.quote(failed_root)}; "
            f"if [ -d {shlex.quote(fault_root)} ] && [ ! -e {shlex.quote(archived)} ]; then "
            f"mv {shlex.quote(fault_root)} {shlex.quote(archived)}; fi; "
            f"mkdir -p {shlex.quote(fault_root)}",
        )

        # Failed-attempt diagnostics are operational state, not publishable
        # evidence.  Keep them with the ignored runtime material so the final
        # artifact manifest contains only the successful, validated run.
        local_archive = self.paths.runtime / "failed-attempts" / attempt
        local_archive.mkdir(parents=True, exist_ok=True)
        for name in ("faults-launch.json", "faults-status.json"):
            source = self.paths.artifact / name
            if source.exists():
                shutil.move(str(source), str(local_archive / name))
        failures = list(state.get("failed_fault_attempts", []))
        failures.append(
            {
                "attempt": attempt,
                "exit_status": int(status),
                "archived_at_utc": utc_now().isoformat(),
            }
        )
        state["failed_fault_attempts"] = failures
        state["status"] = "performance-complete"
        state.pop("faults_attempt", None)
        state.pop("faults_started_at_utc", None)
        self._save_state(state)
        result = {
            "schema_version": "intent-gateway.cloud-faults-retry.v1",
            "run_id": self.run_id,
            "failed_attempt": attempt,
            "exit_status": int(status),
            "next_state": "performance-complete",
        }
        (local_archive / "retry.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return result

    def collect_faults(self) -> dict[str, Any]:
        state = self._load_state()
        attempt = str(state.get("faults_attempt", ""))
        if not attempt:
            raise CloudExperimentError("formal faults have not been launched")
        load_host, load_port = self._renew_management_endpoint(state)
        key = self.paths.runtime / "id_ed25519"
        remote_attempt = f"/opt/intent-gateway/state/attempts/{attempt}"
        status = self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            f"if [ -f {remote_attempt}/done ]; then printf 'done:'; cat {remote_attempt}/exit.status; else echo running; fi",
        )["stdout"].strip()
        progress_raw = self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            "cat /opt/intent-gateway/state/faults/fault-progress.json 2>/dev/null || "
            "echo '{\"completed_trials\":0}'",
        )["stdout"]
        progress = json.loads(progress_raw)
        result = {
            "schema_version": "intent-gateway.cloud-faults-status.v1",
            "run_id": self.run_id,
            "status": status,
            "completed_trials": int(progress.get("completed_trials", 0)),
            "expected_trials": 240,
        }
        (self.paths.artifact / "faults-status.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        if status.startswith("done:") and status != "done:0":
            raise CloudExperimentError("formal fault supervisor failed")
        if status == "done:0":
            destination = self.paths.artifact / "faults"
            destination.mkdir(parents=True, exist_ok=True)
            for name in ("fault-report.json", "race.json"):
                self._download_management_file(
                    f"/opt/intent-gateway/state/faults/{name}",
                    destination / name,
                    state,
                    key,
                    load_host,
                    load_port,
                )
            faults_environment = {
                "schema_version": "intent-gateway.cloud-faults-environment.v1",
                "run_id": self.run_id,
                "bundle_sha256": state["bundle_sha256"],
                "attempt": attempt,
                "race_operation_count": 1000,
                "fault_case_count": 8,
                "repetitions_per_case": 30,
                "counter_epoch": int(state.get("faults_counter_epoch", 0)),
            }
            recovered_race = state.get("recovered_race")
            if isinstance(recovered_race, dict):
                faults_environment.update(
                    {
                        "race_bundle_sha256": recovered_race["bundle_sha256"],
                        "race_attempt": recovered_race["attempt"],
                        "race_recovery_report": recovered_race["recovery_report"],
                        "race_recovery_sha256": recovered_race["validation_sha256"],
                    }
                )
            (self.paths.artifact / "faults-environment.json").write_text(
                json.dumps(faults_environment, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            state["status"] = "faults-complete"
            state["faults_completed_at_utc"] = utc_now().isoformat()
            self._save_state(state)
        return result

    def analyze(self) -> dict[str, Any]:
        state = self._load_state()
        if state.get("status") not in {"faults-complete", "analyzed"}:
            raise CloudExperimentError("validated fault evidence must be collected before analysis")
        script = self.root / "scripts" / "analyze_cloud_experiment.py"
        passes = [self.paths.runtime / "analysis-pass-1", self.paths.runtime / "analysis-pass-2"]
        for destination in passes:
            if destination.exists():
                shutil.rmtree(destination)
            completed = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--artifact",
                    str(self.paths.artifact),
                    "--run-id",
                    self.run_id,
                    "--output",
                    str(destination),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if completed.returncode != 0:
                raise CloudExperimentError(
                    "cloud artifact analysis failed: " + (completed.stderr or completed.stdout)[-4000:]
                )
        first_files = sorted(path.relative_to(passes[0]) for path in passes[0].rglob("*") if path.is_file())
        second_files = sorted(path.relative_to(passes[1]) for path in passes[1].rglob("*") if path.is_file())
        if first_files != second_files or any(
            (passes[0] / relative).read_bytes() != (passes[1] / relative).read_bytes()
            for relative in first_files
        ):
            raise CloudExperimentError("two analysis passes were not byte-identical")
        analysis = self.paths.artifact / "analysis"
        if analysis.exists():
            shutil.rmtree(analysis)
        shutil.copytree(passes[0], analysis)
        plan = json.loads(self.paths.plan_file.read_text(encoding="utf-8"))
        stage = json.loads((self.paths.artifact / "stage-report.json").read_text(encoding="utf-8"))
        performance_environment = json.loads(
            (self.paths.artifact / "performance-environment.json").read_text(encoding="utf-8")
        )
        faults_environment = json.loads(
            (self.paths.artifact / "faults-environment.json").read_text(encoding="utf-8")
        )
        performance_bundle = str(performance_environment.get("bundle_sha256", ""))
        performance_attempt = str(performance_environment.get("attempt", ""))
        performance_resource_attempt = str(performance_environment.get("resource_attempt", ""))
        if (
            performance_environment.get("run_id") != self.run_id
            or not performance_bundle
            or not performance_attempt.endswith(performance_bundle[:12])
            or performance_resource_attempt != f"{performance_attempt}-resources"
        ):
            raise CloudExperimentError("performance environment is not bound to its launch digest")
        fault_bundle = str(faults_environment.get("bundle_sha256", ""))
        fault_attempt = str(faults_environment.get("attempt", ""))
        if (
            faults_environment.get("run_id") != self.run_id
            or not fault_bundle
            or not fault_attempt.endswith(fault_bundle[:12])
            or fault_bundle != str(state["bundle_sha256"])
        ):
            raise CloudExperimentError("fault environment is not bound to its launch digest")
        environment = {
            "schema_version": "intent-gateway.cloud-environment.v1",
            "run_id": self.run_id,
            "region": self.region,
            "zone": plan["zone"],
            "instance_type": plan["instance_type"],
            "operating_system": plan["image"]["ImageName"],
            "topology": {"validators": 4, "gateways": 2, "service_nodes": 1, "load_nodes": 1},
            "performance_bundle_sha256": performance_bundle,
            "fault_bundle_sha256": fault_bundle,
            "race_bundle_sha256": str(
                faults_environment.get("race_bundle_sha256", fault_bundle)
            ),
            "image_ids": stage["image_ids"],
            "network_profiles": ["native", "rtt20", "rtt50-loss"],
            "private_addresses_published": False,
        }
        (self.paths.artifact / "environment.json").write_text(
            json.dumps(environment, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        sensitive_patterns = (
            re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
            re.compile(rb"\bLTAI[A-Za-z0-9]{8,}\b"),
            re.compile(rb'(?i)"(?:access_key_secret|security_token|private_ip|public_ip)"\s*:'),
            re.compile(
                rb"(?<![0-9.])(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}"
                rb"(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?![0-9.])"
            ),
        )
        scanned = 0
        for path in self.paths.artifact.rglob("*"):
            if not path.is_file() or path.suffix in {".gz", ".pdf", ".png"} or path.stat().st_size > 16 * 1024 * 1024:
                continue
            payload = path.read_bytes()
            scanned += 1
            if any(pattern.search(payload) for pattern in sensitive_patterns):
                raise CloudExperimentError(
                    f"credential/private-address scan rejected {path.relative_to(self.paths.artifact)}"
                )
        manifest_path = self.paths.artifact / "artifact-manifest.json"
        checksums_path = self.paths.artifact / "checksums.sha256"
        files = sorted(
            path
            for path in self.paths.artifact.rglob("*")
            if path.is_file() and path not in {manifest_path, checksums_path}
        )
        manifest = {
            "schema_version": "intent-gateway.cloud-artifact-manifest.v1",
            "run_id": self.run_id,
            "files": [
                {
                    "path": path.relative_to(self.paths.artifact).as_posix(),
                    "bytes": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
                for path in files
            ],
            "analysis_byte_identical": True,
            "sensitive_files_scanned": scanned,
            "passed": True,
        }
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        checksum_files = files + [manifest_path]
        checksums_path.write_text(
            "".join(
                f"{sha256_file(path)}  {path.relative_to(self.paths.artifact).as_posix()}\n"
                for path in sorted(checksum_files)
            ),
            encoding="utf-8",
        )
        state["status"] = "analyzed"
        state["analyzed_at_utc"] = utc_now().isoformat()
        self._save_state(state)
        return {
            "schema_version": "intent-gateway.cloud-analysis-gate.v1",
            "run_id": self.run_id,
            "analysis_files": len(first_files),
            "byte_identical": True,
            "artifact_files": len(manifest["files"]),
            "sensitive_files_scanned": scanned,
            "passed": True,
        }

    def cleanup(self) -> dict[str, Any]:
        state = self._load_state(required=False)
        if not state:
            return self.audit()
        resources = state.get("resources", {})
        current = self.audit()["resources"]

        def delete_present(
            label: str,
            resource_id: str,
            product: str,
            operation: str,
            parameters: Mapping[str, Any],
            *,
            timeout_s: float = 300,
        ) -> None:
            if resource_id not in current.get(label, []):
                return
            deadline = time.time() + timeout_s
            while True:
                try:
                    self.client.call(product, operation, dict(parameters))
                    return
                except CloudExperimentError:
                    if resource_id not in self.audit()["resources"].get(label, []):
                        return
                    if time.time() >= deadline:
                        raise
                    time.sleep(5)

        eip = resources.get("eip", {})
        eip_id = str(eip.get("allocation_id", ""))
        if eip.get("associated") and eip_id in current.get("eips", []):
            self.client.call(
                "vpc",
                "UnassociateEipAddress",
                {
                    "RegionId": self.region,
                    "AllocationId": eip["allocation_id"],
                    "InstanceId": resources["instances"]["load"]["instance_id"],
                    "InstanceType": "EcsInstance",
                },
            )
            eip["associated"] = False
            self._save_state(state)
        if eip_id:
            delete_present(
                "eips",
                eip_id,
                "vpc",
                "ReleaseEipAddress",
                {"RegionId": self.region, "AllocationId": eip_id},
            )
            eip["released"] = True
            self._save_state(state)
        instance_ids = [
            str(item["instance_id"])
            for item in resources.get("instances", {}).values()
            if str(item["instance_id"]) in current.get("instances", [])
        ]
        for instance_id in instance_ids:
            delete_present(
                "instances",
                instance_id,
                "ecs",
                "DeleteInstance",
                {"RegionId": self.region, "InstanceId": instance_id, "Force": True},
            )
        if instance_ids:
            self._wait_until_instances_absent(instance_ids, timeout_s=900)
        self._revoke_security_group_dependencies(
            state,
            set(current.get("security_groups", [])),
        )
        for group_id in resources.get("security_groups", {}).values():
            delete_present(
                "security_groups",
                str(group_id),
                "ecs",
                "DeleteSecurityGroup",
                {"RegionId": self.region, "SecurityGroupId": group_id},
            )
        if resources.get("vswitch_id"):
            delete_present(
                "vswitches",
                str(resources["vswitch_id"]),
                "vpc",
                "DeleteVSwitch",
                {"RegionId": self.region, "VSwitchId": resources["vswitch_id"]},
            )
        if resources.get("vpc_id"):
            delete_present(
                "vpcs",
                str(resources["vpc_id"]),
                "vpc",
                "DeleteVpc",
                {"RegionId": self.region, "VpcId": resources["vpc_id"]},
            )
        if resources.get("key_pair_name"):
            delete_present(
                "key_pairs",
                str(resources["key_pair_name"]),
                "ecs",
                "DeleteKeyPairs",
                {
                    "RegionId": self.region,
                    "KeyPairNames": json.dumps([resources["key_pair_name"]]),
                },
            )
        state["status"] = "cleaned"
        state["cleaned_at_utc"] = utc_now().isoformat()
        self._save_state(state)
        audit = self.audit()
        if audit["total"]:
            raise CloudExperimentError("cleanup completed with tagged resources still present")
        return audit

    def _revoke_security_group_dependencies(
        self,
        state: Mapping[str, Any],
        current_group_ids: set[str],
    ) -> None:
        """Remove every cross-group ingress rule created by this runner.

        Alibaba Cloud refuses to delete either side of a referenced security
        group until the ingress authorization is revoked.  Cleanup is
        intentionally tolerant of already-absent permissions so an interrupted
        cleanup can resume with the same RunId.
        """
        groups = state.get("resources", {}).get("security_groups", {})
        rules = (
            ("validator", "tcp", "22/22", "load"),
            ("gateway", "tcp", "22/22", "load"),
            ("service", "tcp", "22/22", "load"),
            ("validator", "tcp", "8545/8545", "gateway"),
            ("validator", "tcp", "8545/8545", "service"),
            ("validator", "tcp", "8545/8545", "load"),
            ("gateway", "tcp", "8443/8443", "load"),
            ("service", "tcp", "9443/9443", "gateway"),
            # Performance-only direct/backend rules are included
            # defensively even when their state marker says they were revoked.
            ("service", "tcp", "1502/1502", "load"),
            ("service", "tcp", "1883/1883", "load"),
            ("service", "tcp", "9444/9444", "load"),
            ("service", "tcp", "10000/10000", "load"),
        )
        for target_name, protocol, port_range, source_name in rules:
            target_id = str(groups.get(target_name, ""))
            source_id = str(groups.get(source_name, ""))
            if target_id not in current_group_ids or source_id not in current_group_ids:
                continue
            try:
                self.client.call(
                    "ecs",
                    "RevokeSecurityGroup",
                    {
                        "RegionId": self.region,
                        "SecurityGroupId": target_id,
                        "IpProtocol": protocol,
                        "PortRange": port_range,
                        "Policy": "accept",
                        "Priority": 1,
                        "SourceGroupId": source_id,
                    },
                )
            except CloudExperimentError as exc:
                missing_rule_codes = (
                    "InvalidPermission.NotFound",
                    "InvalidSecurityGroupRule.RuleNotExist",
                )
                if not any(code in str(exc) for code in missing_rule_codes):
                    raise

    def _select_image(self) -> dict[str, Any]:
        response = self.client.call(
            "ecs",
            "DescribeImages",
            {
                "RegionId": self.region,
                "ImageOwnerAlias": "system",
                "OSType": "linux",
                "Architecture": "x86_64",
                "PageSize": 100,
            },
        )
        images = [
            item
            for item in response.get("Images", {}).get("Image", [])
            if str(item.get("ImageName", "")).startswith("ubuntu_22_04_x64_20G_alibase_")
        ]
        if not images:
            raise CloudExperimentError("no current Ubuntu 22.04 x86_64 system image is available")
        selected = max(images, key=lambda item: str(item.get("CreationTime", "")))
        return {
            "ImageId": str(selected["ImageId"]),
            "ImageName": str(selected["ImageName"]),
            "CreationTime": str(selected.get("CreationTime", "")),
            "SizeGiB": int(selected.get("Size", 0)),
        }

    def _zones(self) -> list[str]:
        response = self.client.call(
            "ecs",
            "DescribeZones",
            {"RegionId": self.region, "InstanceChargeType": "PostPaid", "SpotStrategy": "NoSpot"},
        )
        zones = [str(item["ZoneId"]) for item in response.get("Zones", {}).get("Zone", [])]
        if not zones:
            raise CloudExperimentError("no ECS zones were returned")
        return zones

    def _describe_price(
        self, zone: str, image_id: str, instance_type: str, amount: int, disk_size: int
    ) -> dict[str, Any]:
        return self.client.call(
            "ecs",
            "DescribePrice",
            {
                "RegionId": self.region,
                "ZoneId": zone,
                "ResourceType": "instance",
                "InstanceType": instance_type,
                "ImageId": image_id,
                "Amount": amount,
                "PriceUnit": "Hour",
                "Period": 1,
                "SystemDisk.Category": "cloud_essd",
                "SystemDisk.PerformanceLevel": "PL0",
                "SystemDisk.Size": disk_size,
                "InternetMaxBandwidthOut": 0,
            },
        )

    def _available_instance_types(self, zone: str) -> dict[str, str]:
        response = self.client.call(
            "ecs",
            "DescribeAvailableResource",
            {
                "RegionId": self.region,
                "ZoneId": zone,
                "DestinationResource": "InstanceType",
                "InstanceChargeType": "PostPaid",
                "SpotStrategy": "NoSpot",
            },
        )
        result: dict[str, str] = {}
        for zone_item in response.get("AvailableZones", {}).get("AvailableZone", []):
            for available in zone_item.get("AvailableResources", {}).get("AvailableResource", []):
                for item in available.get("SupportedResources", {}).get("SupportedResource", []):
                    value = str(item.get("Value", ""))
                    category = str(item.get("StatusCategory", item.get("Status", "")))
                    if value:
                        result[value] = category
        return result

    @staticmethod
    def _trade_price(response: Mapping[str, Any]) -> float:
        try:
            return float(response["PriceInfo"]["Price"]["TradePrice"])
        except (KeyError, TypeError, ValueError) as exc:
            raise CloudExperimentError("DescribePrice response has no numeric trade price") from exc

    @staticmethod
    def _currency(response: Mapping[str, Any]) -> str:
        return str(response.get("PriceInfo", {}).get("Price", {}).get("Currency", ""))

    def _load_plan(self, expected_sha: str) -> dict[str, Any]:
        if not self.paths.plan_file.exists():
            raise CloudExperimentError("plan.json is absent; run plan before provision")
        value = json.loads(self.paths.plan_file.read_text(encoding="utf-8"))
        stored = str(value.pop("plan_sha256", ""))
        actual = sha256_json(value)
        value["plan_sha256"] = stored
        if stored != actual or stored != expected_sha:
            raise CloudExperimentError("plan digest does not match the approved plan")
        if float(value["forecast_upper_bound"]) > MAX_BUDGET_CNY:
            raise CloudExperimentError("approved plan exceeds the budget cap")
        return value

    def _ensure_ssh_key(self, state: dict[str, Any]) -> None:
        private_key = self.paths.runtime / "id_ed25519"
        public_key = self.paths.runtime / "id_ed25519.pub"
        if not private_key.exists():
            completed = subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private_key)],
                capture_output=True,
                text=True,
                check=False,
            )
            if completed.returncode != 0:
                raise CloudExperimentError(f"failed to generate ephemeral SSH key: {completed.stderr.strip()}")
        key_name = self._name("ssh")
        existing = self.client.call(
            "ecs",
            "DescribeKeyPairs",
            {"RegionId": self.region, "KeyPairName": key_name, "PageSize": 50},
        )
        if not existing.get("KeyPairs", {}).get("KeyPair", []):
            self.client.call(
                "ecs",
                "ImportKeyPair",
                {
                    "RegionId": self.region,
                    "KeyPairName": key_name,
                    "PublicKeyBody": public_key.read_text(encoding="utf-8").strip(),
                },
            )
        state["resources"]["key_pair_name"] = key_name
        self._save_state(state)

    def _authorize_security_groups(self, state: Mapping[str, Any], admin_cidr: str) -> None:
        groups = state["resources"]["security_groups"]
        self._authorize(groups["load"], "tcp", "22/22", source_cidr=admin_cidr)
        for target in ("validator", "gateway", "service"):
            self._authorize(groups[target], "tcp", "22/22", source_group=groups["load"])
        # Basic security groups permit traffic among members of the same group;
        # Alibaba Cloud rejects a rule whose source and destination group IDs
        # are identical.  Therefore validator RLPx stays validator-only without
        # an explicit 30303 ingress rule.
        for source in ("gateway", "service", "load"):
            self._authorize(groups["validator"], "tcp", "8545/8545", source_group=groups[source])
        self._authorize(groups["gateway"], "tcp", "8443/8443", source_group=groups["load"])
        self._authorize(groups["service"], "tcp", "9443/9443", source_group=groups["gateway"])

    def _authorize(
        self,
        group_id: str,
        protocol: str,
        port_range: str,
        *,
        source_cidr: str | None = None,
        source_group: str | None = None,
    ) -> None:
        parameters: dict[str, Any] = {
            "RegionId": self.region,
            "SecurityGroupId": group_id,
            "IpProtocol": protocol,
            "PortRange": port_range,
            "Policy": "accept",
            "Priority": 1,
        }
        if source_cidr:
            parameters["SourceCidrIp"] = source_cidr
        if source_group:
            parameters["SourceGroupId"] = source_group
        parameters["ClientToken"] = self._client_token(
            f"rule-{group_id}-{protocol}-{port_range}-{source_cidr or source_group}"
        )
        self.client.call("ecs", "AuthorizeSecurityGroup", parameters)

    def _revoke_performance_baseline_rules(self, state: dict[str, Any]) -> None:
        if not state.get("performance_baseline_rules"):
            return
        groups = state["resources"]["security_groups"]
        revoked = set(state.get("performance_baseline_rules_revoked", []))
        for port_range in ("1502/1502", "1883/1883", "9444/9444", "10000/10000"):
            if port_range in revoked:
                continue
            try:
                self.client.call(
                    "ecs",
                    "RevokeSecurityGroup",
                    {
                        "RegionId": self.region,
                        "SecurityGroupId": groups["service"],
                        "IpProtocol": "tcp",
                        "PortRange": port_range,
                        "Policy": "accept",
                        "Priority": 1,
                        "SourceGroupId": groups["load"],
                    },
                )
            except CloudExperimentError as exc:
                if "InvalidPermission.NotFound" not in str(exc):
                    raise
            revoked.add(port_range)
            state["performance_baseline_rules_revoked"] = sorted(revoked)
            self._save_state(state)
        state["performance_baseline_rules"] = False
        state["performance_baseline_rules_revoked_at_utc"] = utc_now().isoformat()
        self._save_state(state)

    def _wait_for_instances(self, state: Mapping[str, Any], target: str, timeout_s: float) -> None:
        ids = [item["instance_id"] for item in state["resources"]["instances"].values()]
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            response = self.client.call(
                "ecs",
                "DescribeInstances",
                {"RegionId": self.region, "InstanceIds": json.dumps(ids), "PageSize": 100},
            )
            statuses = {str(item["InstanceId"]): str(item["Status"]) for item in response["Instances"]["Instance"]}
            if len(statuses) == len(ids) and all(status == target for status in statuses.values()):
                return
            time.sleep(5)
        raise CloudExperimentError(f"instances did not reach {target} within {timeout_s:.0f} seconds")

    def _wait_until_instances_absent(self, ids: Sequence[str], timeout_s: float) -> None:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            response = self.client.call(
                "ecs",
                "DescribeInstances",
                {"RegionId": self.region, "InstanceIds": json.dumps(list(ids)), "PageSize": 100},
            )
            if not response.get("Instances", {}).get("Instance", []):
                return
            time.sleep(5)
        raise CloudExperimentError("deleted ECS instances are still visible")

    def _wait_vpc_available(self, vpc_id: str, timeout_s: float) -> None:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            response = self.client.call(
                "vpc",
                "DescribeVpcs",
                {"RegionId": self.region, "VpcId": vpc_id, "PageSize": 50},
            )
            values = response.get("Vpcs", {}).get("Vpc", [])
            if len(values) == 1 and str(values[0].get("Status", "")).lower() == "available":
                return
            time.sleep(3)
        raise CloudExperimentError(f"VPC {vpc_id} did not become available")

    def _refresh_instance_addresses(self, state: dict[str, Any]) -> None:
        ids = [item["instance_id"] for item in state["resources"]["instances"].values()]
        response = self.client.call(
            "ecs",
            "DescribeInstances",
            {"RegionId": self.region, "InstanceIds": json.dumps(ids), "PageSize": 100},
        )
        by_id = {str(item["InstanceId"]): item for item in response["Instances"]["Instance"]}
        for role, item in state["resources"]["instances"].items():
            raw = by_id[item["instance_id"]]
            addresses = raw.get("VpcAttributes", {}).get("PrivateIpAddress", {}).get("IpAddress", [])
            if len(addresses) != 1:
                raise CloudExperimentError(f"{role} has no unique VPC private address")
            item["private_ip"] = str(addresses[0])
            item["status"] = str(raw["Status"])
        self._save_state(state)

    def _ssh(
        self,
        host: str,
        key: Path,
        command: str,
        *,
        port: int = 22,
        proxy: str | None = None,
        proxy_port: int = 22,
        timeout_s: float = 60,
    ) -> dict[str, Any]:
        arguments = [
            "ssh",
            "-i",
            str(key),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            f"UserKnownHostsFile={self.paths.runtime / 'known_hosts'}",
            "-o",
            "ConnectTimeout=15",
            "-o",
            "LogLevel=ERROR",
            "-p",
            str(port),
        ]
        if proxy:
            arguments.extend(["-J", f"root@{proxy}:{proxy_port}"])
        arguments.extend([f"root@{host}", command])
        try:
            completed = subprocess.run(
                arguments,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=timeout_s,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = (
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            stderr = (
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
            return {
                # OpenSSH reserves 255 for transport/session failures. Mapping
                # a local communicate timeout to the same class lets callers
                # renew the Session Manager tunnel without treating an unknown
                # remote result as an application failure.
                "exit_code": 255,
                "stdout": stdout[-8000:],
                "stderr": (
                    stderr + f"\nSSH command timed out after {timeout_s:.0f} seconds"
                ).strip()[-8000:],
            }
        return {
            "exit_code": completed.returncode,
            "stdout": completed.stdout[-8000:],
            "stderr": completed.stderr[-8000:],
        }

    def _ssh_required(
        self,
        host: str,
        key: Path,
        command: str,
        *,
        port: int = 22,
        proxy: str | None = None,
        proxy_port: int = 22,
        timeout_s: float = 60,
    ) -> dict[str, Any]:
        result = self._ssh(
            host,
            key,
            command,
            port=port,
            proxy=proxy,
            proxy_port=proxy_port,
            timeout_s=timeout_s,
        )
        if result["exit_code"] != 0:
            raise CloudExperimentError(
                f"remote command failed on {host} (exit {result['exit_code']}): "
                f"{result['stderr'] or result['stdout'] or '<no remote output>'}"
            )
        return result

    def _ssh_idempotent_required(
        self,
        state: Mapping[str, Any],
        host: str,
        port: int,
        key: Path,
        command: str,
        *,
        timeout_s: float = 60,
    ) -> dict[str, Any]:
        """Retry only transport failures for a caller-declared idempotent command."""

        result: dict[str, Any] = {"exit_code": 255, "stdout": "", "stderr": "not run"}
        for attempt in range(3):
            if attempt:
                host, port = self._renew_management_endpoint(state)
            try:
                result = self._ssh(host, key, command, port=port, timeout_s=timeout_s)
            except subprocess.TimeoutExpired as exc:
                result = {
                    "exit_code": 255,
                    "stdout": "",
                    "stderr": f"SSH command timed out after {exc.timeout} seconds",
                }
            if result["exit_code"] == 0:
                return result
            if result["exit_code"] != 255:
                break
            time.sleep(1)
        raise CloudExperimentError(
            f"idempotent remote command failed on {host} (exit {result['exit_code']}): "
            f"{result['stderr'] or result['stdout'] or '<no remote output>'}"
        )

    def _ssh_via_load(
        self,
        private_host: str,
        key: Path,
        command: str,
        *,
        load_host: str,
        load_port: int,
        remote_key: str = "/opt/intent-gateway/stage/relay-key",
    ) -> dict[str, Any]:
        nested = (
            f"ssh -i {shlex.quote(remote_key)} -o BatchMode=yes -o StrictHostKeyChecking=no "
            f"-o UserKnownHostsFile=/opt/intent-gateway/stage/known_hosts "
            f"-o ConnectTimeout=15 -o LogLevel=ERROR "
            f"root@{shlex.quote(private_host)} {shlex.quote(command)}"
        )
        return self._ssh(load_host, key, nested, port=load_port)

    def _scp_required(self, source: Path, destination: str, key: Path, *, port: int = 22) -> None:
        command = [
            "scp",
            "-i",
            str(key),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            f"UserKnownHostsFile={self.paths.runtime / 'known_hosts'}",
            "-o",
            "LogLevel=ERROR",
            "-P",
            str(port),
            str(source),
            destination,
        ]
        completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if completed.returncode != 0:
            raise CloudExperimentError(f"SCP failed: {completed.stderr.strip()}")

    def _scp_management(
        self,
        source: Path,
        destination: str,
        key: Path,
        state: Mapping[str, Any],
        *,
        port: int,
    ) -> None:
        last_error: CloudExperimentError | None = None
        for attempt in range(3):
            try:
                self._scp_required(source, destination, key, port=port)
                return
            except CloudExperimentError as exc:
                last_error = exc
                if attempt < 2:
                    self._renew_management_endpoint(state)
                    time.sleep(1)
        assert last_error is not None
        raise last_error

    def _download_management_file(
        self,
        remote_path: str,
        destination: Path,
        state: Mapping[str, Any],
        key: Path,
        load_host: str,
        load_port: int,
    ) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_suffix(destination.suffix + ".part")
        last_error = "download not attempted"
        for attempt in range(3):
            command = [
                "scp",
                "-i",
                str(key),
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                f"UserKnownHostsFile={self.paths.runtime / 'known_hosts'}",
                "-o",
                "LogLevel=ERROR",
                "-P",
                str(load_port),
                f"root@{load_host}:{remote_path}",
                str(temporary),
            ]
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if completed.returncode == 0:
                os.replace(temporary, destination)
                return
            last_error = completed.stderr.strip()
            if temporary.exists():
                temporary.unlink()
            if attempt < 2:
                load_host, load_port = self._renew_management_endpoint(state)
                time.sleep(1)
        raise CloudExperimentError(f"SCP download failed: {last_error}")

    def _upload_resumable(
        self,
        source: Path,
        remote_path: str,
        state: Mapping[str, Any],
        key: Path,
        load_host: str,
        load_port: int,
        *,
        chunk_bytes: int = 16 * 1024 * 1024,
    ) -> None:
        chunk_dir = self.paths.runtime / f"{source.name}.parts"
        complete_digest = sha256_file(source)
        digest_marker = chunk_dir / "source.sha256"
        if chunk_dir.exists() and (
            not digest_marker.exists()
            or digest_marker.read_text(encoding="utf-8").strip() != complete_digest
        ):
            shutil.rmtree(chunk_dir)
        chunk_dir.mkdir(parents=True, exist_ok=True)
        digest_marker.write_text(complete_digest + "\n", encoding="utf-8")
        expected_chunks = (source.stat().st_size + chunk_bytes - 1) // chunk_bytes
        chunks: list[Path] = []
        with source.open("rb") as stream:
            for index in range(expected_chunks):
                path = chunk_dir / f"chunk-{index:04d}"
                payload = stream.read(chunk_bytes)
                if not path.exists() or path.stat().st_size != len(payload):
                    temporary = path.with_suffix(".tmp")
                    temporary.write_bytes(payload)
                    os.replace(temporary, path)
                chunks.append(path)
        manifest = chunk_dir / "SHA256SUMS"
        manifest.write_text(
            "".join(f"{sha256_file(path)}  {path.name}\n" for path in chunks),
            encoding="utf-8",
        )
        remote_parts = remote_path + ".parts"
        self._ssh_required(load_host, key, f"mkdir -p {remote_parts}; chmod 700 {remote_parts}", port=load_port)
        self._scp_required(manifest, f"root@{load_host}:{remote_parts}/SHA256SUMS", key, port=load_port)
        inventory = self._ssh_required(
            load_host,
            key,
            (
                f"cd {remote_parts}; while read digest name; do "
                "if [ -f \"$name\" ] && printf '%s  %s\\n' \"$digest\" \"$name\" | "
                "sha256sum -c - >/dev/null 2>&1; then printf '%s\\n' \"$name\"; fi; done < SHA256SUMS"
            ),
            port=load_port,
        )
        present = set(inventory["stdout"].splitlines())
        uploaded = 0
        for path in chunks:
            if path.name in present:
                continue
            if uploaded and uploaded % 4 == 0:
                load_host, load_port = self._renew_management_endpoint(state)
            remote_temporary = f"{remote_parts}/{path.name}.tmp"
            self._scp_required(path, f"root@{load_host}:{remote_temporary}", key, port=load_port)
            digest = sha256_file(path)
            self._ssh_required(
                load_host,
                key,
                f"echo '{digest}  {remote_temporary}' | sha256sum -c -; mv {remote_temporary} {remote_parts}/{path.name}",
                port=load_port,
            )
            uploaded += 1
        load_host, load_port = self._renew_management_endpoint(state)
        self._ssh_required(
            load_host,
            key,
            (
                f"cd {remote_parts}; sha256sum -c SHA256SUMS; "
                f"cat chunk-* > {remote_path}.tmp; "
                f"echo '{complete_digest}  {remote_path}.tmp' | sha256sum -c -; "
                f"mv {remote_path}.tmp {remote_path}"
            ),
            port=load_port,
            timeout_s=300,
        )

    def _renew_management_endpoint(self, state: Mapping[str, Any]) -> tuple[str, int]:
        pid_file = self.paths.runtime / "session-forward.pid"
        if self._port_open("127.0.0.1", 10024) and self._management_ssh_ready(10024):
            return "127.0.0.1", 10024
        self._retire_management_tunnel(state, 10024, pid_file)
        return self._management_endpoint(state)

    def _retire_management_tunnel(
        self,
        state: Mapping[str, Any],
        local_port: int,
        pid_file: Path,
    ) -> None:
        """Retire only the validated ali-instance-cli process owning the listener."""

        if not self._port_open("127.0.0.1", local_port):
            pid_file.unlink(missing_ok=True)
            return
        owner = self._local_listening_pid(local_port)
        if owner is None:
            raise CloudExperimentError("could not resolve the unhealthy management tunnel owner")
        metadata = self._windows_process_metadata(owner)
        executable = self.root / "tmp" / "cloud" / "tools" / "ali-instance-cli.exe"
        expected_instance = str(state["resources"]["instances"]["load"]["instance_id"])
        command_line = str(metadata.get("CommandLine", "")) if metadata else ""
        actual_executable = str(metadata.get("ExecutablePath", "")) if metadata else ""
        if (
            not metadata
            or os.path.normcase(os.path.abspath(actual_executable))
            != os.path.normcase(os.path.abspath(executable))
            or "portforward" not in command_line
            or f"-l {local_port}" not in command_line
            or expected_instance not in command_line
        ):
            raise CloudExperimentError("management port is owned by an unexpected process")
        try:
            os.kill(owner, signal.SIGTERM)
        except OSError as exc:
            raise CloudExperimentError("could not terminate the unhealthy management tunnel") from exc
        deadline = time.time() + 15
        while time.time() < deadline and self._port_open("127.0.0.1", local_port):
            time.sleep(0.1)
        if self._port_open("127.0.0.1", local_port):
            raise CloudExperimentError("could not retire the unhealthy management tunnel")
        pid_file.unlink(missing_ok=True)

    @staticmethod
    def _local_listening_pid(local_port: int) -> int | None:
        if os.name != "nt":
            return None
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                (
                    "$values = @(Get-NetTCPConnection -State Listen "
                    f"-LocalPort {local_port} -ErrorAction SilentlyContinue | "
                    "Select-Object -ExpandProperty OwningProcess -Unique); "
                    "$values | ConvertTo-Json -Compress"
                ),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15,
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            return None
        try:
            value = json.loads(completed.stdout)
        except json.JSONDecodeError:
            return None
        values = value if isinstance(value, list) else [value]
        pids = {int(item) for item in values if int(item) > 0}
        return next(iter(pids)) if len(pids) == 1 else None

    @staticmethod
    def _windows_process_metadata(process_id: int) -> dict[str, Any] | None:
        if os.name != "nt":
            return None
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                (
                    f"$item = Get-CimInstance Win32_Process -Filter 'ProcessId={process_id}'; "
                    "if ($null -ne $item) { $item | Select-Object ProcessId,ExecutablePath,CommandLine "
                    "| ConvertTo-Json -Compress }"
                ),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15,
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            return None
        try:
            value = json.loads(completed.stdout)
        except json.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def _generate_qbft(self, role_ips: Mapping[str, str]) -> None:
        output = self.paths.runtime / "qbft"
        keys_output = output / "generated"
        if not (keys_output / "genesis.json").exists():
            output.mkdir(parents=True, exist_ok=True)
            if keys_output.exists():
                shutil.rmtree(keys_output)
            config = (self.root / "deploy" / "local" / "qbft" / "qbftConfigFile.json").resolve()
            completed = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "-v",
                    f"{config}:/config.json:ro",
                    "-v",
                    f"{output.resolve()}:/network",
                    "hyperledger/besu:24.12.2",
                    "operator",
                    "generate-blockchain-config",
                    "--config-file=/config.json",
                    "--to=/network/generated",
                    "--private-key-file-name=key",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=180,
            )
            generated_complete = (keys_output / "genesis.json").exists() and len(
                [path for path in (keys_output / "keys").glob("*") if path.is_dir()]
            ) == 4
            if completed.returncode != 0 and not generated_complete:
                raise CloudExperimentError(f"QBFT identity generation failed: {completed.stderr}")
        key_dirs = sorted(path for path in (keys_output / "keys").iterdir() if path.is_dir())
        if len(key_dirs) != 4:
            raise CloudExperimentError("QBFT generation did not produce four validator identities")
        output.mkdir(parents=True, exist_ok=True)
        shutil.copy2(keys_output / "genesis.json", output / "genesis.json")
        enodes: list[str] = []
        public_validators: list[dict[str, str]] = []
        for index, source in enumerate(key_dirs, 1):
            role = f"validator-{index}"
            role_dir = output / role
            role_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / "key", role_dir / "key")
            shutil.copy2(source / "key.pub", role_dir / "key.pub")
            public_key = (source / "key.pub").read_text(encoding="utf-8").strip().removeprefix("0x")
            enodes.append(f"enode://{public_key}@{role_ips[role]}:30303")
            public_validators.append(
                {"role": role, "address": source.name, "public_key": "0x" + public_key}
            )
        (output / "static-nodes.json").write_text(
            json.dumps(enodes, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (output / "validators-public.json").write_text(
            json.dumps(public_validators, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    def _build_runtime_bundle(
        self,
        role_ips: Mapping[str, str],
        identity_manifest: Mapping[str, Any],
    ) -> tuple[Path, str, dict[str, str], dict[str, tuple[Path, str]]]:
        runtime = self.paths.runtime
        bundle_root = runtime / "bundle-root"
        if bundle_root.exists():
            shutil.rmtree(bundle_root)
        bundle_root.mkdir(parents=True)
        docker_static = self.root / "tmp" / "cloud" / "build" / f"docker-{DOCKER_STATIC_VERSION}.tgz"
        if not docker_static.exists():
            raise CloudExperimentError(
                f"missing Docker static runtime {docker_static}; download the pinned linux/amd64 archive first"
            )
        shutil.copy2(docker_static, bundle_root / "docker-static.tgz")
        image_ids: dict[str, str] = {}
        for image in CLOUD_IMAGES:
            completed = subprocess.run(
                ["docker", "image", "inspect", image, "--format", "{{.Id}}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if completed.returncode != 0:
                raise CloudExperimentError(f"required Linux/amd64 image is absent: {image}")
            image_ids[image] = completed.stdout.strip()
        bundle = runtime / "runtime-bundle.tar.gz"
        input_marker = runtime / "runtime-bundle.input.json"
        input_files = [
            docker_static,
            runtime / "qbft" / "genesis.json",
            runtime / "qbft" / "static-nodes.json",
            runtime / "qbft" / "validators-public.json",
            self.root / "deploy" / "cloud" / "mosquitto.conf",
            self.root / "deploy" / "cloud" / "envoy.yaml",
            self.root / "deploy" / "cloud" / "policy.rego",
            self.root / "deploy" / "cloud" / "launch-supervisor.sh",
            self.root / "scripts" / "run_cloud_performance_master.py",
            self.root / "scripts" / "run_cloud_resource_sampler.py",
            self.root / "scripts" / "run_cloud_faults_master.py",
        ] + [runtime / "qbft" / f"validator-{index}" / "key.pub" for index in range(1, 5)]
        build_input = {
            "schema_version": "intent-gateway.runtime-bundle-input.v1",
            "run_id": self.run_id,
            "images": image_ids,
            "files": {str(path.relative_to(self.root)): sha256_file(path) for path in input_files},
            "identity_public": identity_manifest,
            "role_private_addresses": dict(role_ips),
        }
        if bundle.exists() and input_marker.exists():
            previous = json.loads(input_marker.read_text(encoding="utf-8"))
            if previous == build_input:
                role_bundles = self._build_role_secret_bundles(identities, runtime / "qbft")
                self._validate_bundle_boundaries(bundle, role_bundles)
                return bundle, sha256_file(bundle), image_ids, role_bundles
        images_tar = bundle_root / "oci-images.tar"
        completed = subprocess.run(
            ["docker", "save", "-o", str(images_tar), *CLOUD_IMAGES],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=900,
        )
        if completed.returncode != 0:
            raise CloudExperimentError(f"docker save failed: {completed.stderr}")
        qbft_public = bundle_root / "qbft"
        qbft_public.mkdir()
        for name in ("genesis.json", "static-nodes.json", "validators-public.json"):
            shutil.copy2(runtime / "qbft" / name, qbft_public / name)
        for index in range(1, 5):
            source = runtime / "qbft" / f"validator-{index}" / "key.pub"
            destination = qbft_public / f"validator-{index}"
            destination.mkdir()
            shutil.copy2(source, destination / "key.pub")
        shutil.copy2(self.root / "deploy" / "cloud" / "mosquitto.conf", bundle_root / "mosquitto.conf")
        shutil.copy2(self.root / "deploy" / "cloud" / "envoy.yaml", bundle_root / "envoy.yaml")
        shutil.copy2(self.root / "deploy" / "cloud" / "policy.rego", bundle_root / "policy.rego")
        shutil.copy2(
            self.root / "scripts" / "run_cloud_performance_master.py",
            bundle_root / "run_cloud_performance_master.py",
        )
        shutil.copy2(
            self.root / "scripts" / "run_cloud_resource_sampler.py",
            bundle_root / "run_cloud_resource_sampler.py",
        )
        shutil.copy2(
            self.root / "scripts" / "run_cloud_faults_master.py",
            bundle_root / "run_cloud_faults_master.py",
        )
        shutil.copy2(
            self.root / "deploy" / "cloud" / "launch-supervisor.sh",
            bundle_root / "launch-supervisor.sh",
        )
        identities = runtime / "identities"
        distribution = bundle_root / "identities"
        distribution.mkdir()
        shutil.copy2(identities / "ca.cert.pem", distribution / "ca.cert.pem")
        manifest = {
            "schema_version": "intent-gateway.runtime-bundle.v1",
            "run_id": self.run_id,
            "region": self.region,
            "roles": list(ROLES),
            "role_private_addresses": dict(role_ips),
            "images": image_ids,
            "docker_static_version": DOCKER_STATIC_VERSION,
            "docker_static_sha256": sha256_file(docker_static),
            "identity_public": identity_manifest,
        }
        (bundle_root / "runtime-manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        self._write_deterministic_tar_gz(
            bundle,
            [
                (path, path.relative_to(bundle_root).as_posix())
                for path in sorted(bundle_root.rglob("*"))
                if path.is_file()
            ],
        )
        input_marker.write_text(json.dumps(build_input, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        role_bundles = self._build_role_secret_bundles(identities, runtime / "qbft")
        self._validate_bundle_boundaries(bundle, role_bundles)
        return bundle, sha256_file(bundle), image_ids, role_bundles

    def _prepare_load_build_bundle(
        self,
        role_ips: Mapping[str, str],
        identity_manifest: Mapping[str, Any],
    ) -> tuple[Path, str, dict[str, tuple[Path, str]]]:
        runtime = self.paths.runtime
        build_root = runtime / "load-build-source"
        if build_root.exists():
            shutil.rmtree(build_root)
        build_root.mkdir(parents=True)
        shutil.copy2(self.root / "deploy" / "cloud" / "Dockerfile.remote", build_root / "Dockerfile")
        shutil.copy2(
            self.root / "deploy" / "cloud" / "build-runtime-on-load.sh",
            build_root / "build-runtime-on-load.sh",
        )
        ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo")
        shutil.copytree(self.root / "src", build_root / "src", ignore=ignore)
        for controller_only in ("cloud_experiment.py", "cloud_materials.py"):
            (build_root / "src" / "intent_gateway" / controller_only).unlink()
        shutil.copytree(self.root / "experiments", build_root / "experiments", ignore=ignore)
        scripts = build_root / "scripts"
        scripts.mkdir()
        for name in (
            "run_cloud_role.py",
            "run_matched_integration.py",
            "report_matched_integration.py",
            "run_cloud_workload.py",
            "run_cloud_baseline.py",
            "run_cloud_performance.py",
            "run_cloud_performance_master.py",
            "run_cloud_resource_sampler.py",
            "run_cloud_fault_client.py",
            "run_cloud_faults_master.py",
            "setup_cloud_contract.py",
        ):
            shutil.copy2(self.root / "scripts" / name, scripts / name)
        artifact_source = (
            self.root
            / "artifacts"
            / "hardhat"
            / "contracts"
            / "VerifiableReservationGateway.sol"
            / "VerifiableReservationGateway.json"
        )
        artifact_destination = (
            build_root
            / "artifacts"
            / "hardhat"
            / "contracts"
            / "VerifiableReservationGateway.sol"
        )
        artifact_destination.mkdir(parents=True)
        shutil.copy2(artifact_source, artifact_destination / artifact_source.name)
        public = build_root / "bundle-root"
        public.mkdir()
        qbft_public = public / "qbft"
        qbft_public.mkdir()
        for name in ("genesis.json", "static-nodes.json", "validators-public.json"):
            shutil.copy2(runtime / "qbft" / name, qbft_public / name)
        for index in range(1, 5):
            destination = qbft_public / f"validator-{index}"
            destination.mkdir()
            shutil.copy2(runtime / "qbft" / f"validator-{index}" / "key.pub", destination / "key.pub")
        identities = runtime / "identities"
        (public / "identities").mkdir()
        shutil.copy2(identities / "ca.cert.pem", public / "identities" / "ca.cert.pem")
        shutil.copy2(self.root / "deploy" / "cloud" / "mosquitto.conf", public / "mosquitto.conf")
        shutil.copy2(self.root / "deploy" / "cloud" / "envoy.yaml", public / "envoy.yaml")
        shutil.copy2(self.root / "deploy" / "cloud" / "policy.rego", public / "policy.rego")
        shutil.copy2(
            self.root / "scripts" / "run_cloud_performance_master.py",
            public / "run_cloud_performance_master.py",
        )
        shutil.copy2(
            self.root / "scripts" / "run_cloud_resource_sampler.py",
            public / "run_cloud_resource_sampler.py",
        )
        shutil.copy2(
            self.root / "scripts" / "run_cloud_faults_master.py",
            public / "run_cloud_faults_master.py",
        )
        shutil.copy2(
            self.root / "deploy" / "cloud" / "launch-supervisor.sh",
            public / "launch-supervisor.sh",
        )
        manifest = {
            "schema_version": "intent-gateway.runtime-bundle.v1",
            "run_id": self.run_id,
            "region": self.region,
            "roles": list(ROLES),
            "role_private_addresses": dict(role_ips),
            "docker_static_version": DOCKER_STATIC_VERSION,
            "identity_public": identity_manifest,
            "build_location": "load-management-node",
        }
        (public / "runtime-manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        source_bundle = runtime / "load-build-source.tar.gz"
        self._write_deterministic_tar_gz(
            source_bundle,
            [
                (path, path.relative_to(build_root).as_posix())
                for path in build_root.rglob("*")
                if path.is_file()
            ],
        )
        role_bundles = self._build_role_secret_bundles(identities, runtime / "qbft")
        self._validate_bundle_boundaries(source_bundle, role_bundles)
        return source_bundle, sha256_file(source_bundle), role_bundles

    def _build_runtime_on_load(
        self,
        source_bundle: Path,
        source_sha: str,
        state: Mapping[str, Any],
        key: Path,
        load_host: str,
        load_port: int,
    ) -> tuple[str, dict[str, str]]:
        remote_stage = "/opt/intent-gateway/stage"
        remote_source = f"{remote_stage}/load-build-source.tar.gz"
        ready = self._ssh(
            load_host,
            key,
            (
                "test -f /opt/intent-gateway/build/source.sha256 "
                f"&& test \"$(cat /opt/intent-gateway/build/source.sha256)\" = '{source_sha}' "
                "&& test -f /opt/intent-gateway/build/done "
                "&& test \"$(cat /opt/intent-gateway/build/exit.status)\" = 0 "
                "&& test -f /opt/intent-gateway/build/runtime-bundle.tar.gz"
            ),
            port=load_port,
        )
        if ready["exit_code"] != 0:
            self._scp_management(
                source_bundle,
                f"root@{load_host}:{remote_source}",
                key,
                state,
                port=load_port,
            )
            self._ssh_required(
                load_host,
                key,
                (
                    f"echo '{source_sha}  {remote_source}' | sha256sum -c -; "
                    "rm -rf /opt/intent-gateway/build.new; mkdir -p /opt/intent-gateway/build.new; "
                    f"tar -xzf {remote_source} -C /opt/intent-gateway/build.new; "
                    "rm -rf /opt/intent-gateway/build; mv /opt/intent-gateway/build.new /opt/intent-gateway/build; "
                    f"printf '%s\\n' '{source_sha}' > /opt/intent-gateway/build/source.sha256; "
                    "chmod 0755 /opt/intent-gateway/build/build-runtime-on-load.sh; "
                    "setsid nohup sh -c '/opt/intent-gateway/build/build-runtime-on-load.sh "
                    ">/opt/intent-gateway/build/stdout.log 2>/opt/intent-gateway/build/stderr.log; "
                    "status=$?; printf \"%s\\n\" \"$status\" >/opt/intent-gateway/build/exit.status; "
                    "touch /opt/intent-gateway/build/done' >/dev/null 2>&1 </dev/null &"
                ),
                port=load_port,
            )
            deadline = time.time() + 1800
            polls = 0
            while time.time() < deadline:
                if polls and polls % 3 == 0:
                    load_host, load_port = self._renew_management_endpoint(state)
                status = self._ssh(
                    load_host,
                    key,
                    "if [ -f /opt/intent-gateway/build/done ]; then cat /opt/intent-gateway/build/exit.status; else echo running; fi",
                    port=load_port,
                )
                value = status["stdout"].strip()
                if status["exit_code"] == 0 and value != "running":
                    if value != "0":
                        logs = self._ssh(
                            load_host,
                            key,
                            "tail -n 80 /opt/intent-gateway/build/stderr.log",
                            port=load_port,
                        )["stdout"]
                        raise CloudExperimentError(
                            "load-node runtime build failed: " + AliyunCLI._redact_error(logs)[-4000:]
                        )
                    break
                polls += 1
                time.sleep(10)
            else:
                raise CloudExperimentError("load-node runtime build timed out")
        metadata = self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            (
                "set -eu; cd /opt/intent-gateway/build; "
                "if tar -tzf runtime-bundle.tar.gz | grep -Eq "
                "'(^|/)(ca\\.key\\.pem|[^/]+\\.key\\.pem|[^/]+\\.ethereum-key|postgres\\.password|validator-[1-4]/key)$'; "
                "then exit 41; fi; cat runtime-bundle.sha256; cat image-ids.txt"
            ),
        )["stdout"].splitlines()
        if len(metadata) != 5:
            raise CloudExperimentError("load-node runtime build metadata is incomplete")
        bundle_sha = metadata[0].strip()
        if not re.fullmatch(r"[0-9a-f]{64}", bundle_sha):
            raise CloudExperimentError("load-node runtime bundle digest is invalid")
        image_ids: dict[str, str] = {}
        for line in metadata[1:]:
            image, separator, image_id = line.partition("|")
            if not separator or not image_id.startswith("sha256:"):
                raise CloudExperimentError("load-node image identity is invalid")
            image_ids[image] = image_id
        self._ssh_idempotent_required(
            state,
            load_host,
            load_port,
            key,
            "cp /opt/intent-gateway/build/runtime-bundle.tar.gz /opt/intent-gateway/stage/runtime-bundle.tar.gz",
        )
        return bundle_sha, image_ids

    def _build_role_secret_bundles(
        self, identities: Path, qbft: Path
    ) -> dict[str, tuple[Path, str]]:
        placements = {
            "load": ("admin.ethereum-key", "device-alpha.key.pem", "device-alpha.cert.pem"),
            "gateway-a": (
                "gateway-a.ethereum-key",
                "gateway-a.key.pem",
                "gateway-a.cert.pem",
                "gateway-a-ingress.key.pem",
                "gateway-a-ingress.cert.pem",
            ),
            "gateway-b": (
                "gateway-b.ethereum-key",
                "gateway-b.key.pem",
                "gateway-b.cert.pem",
                "gateway-b-ingress.key.pem",
                "gateway-b-ingress.cert.pem",
            ),
            "service": (
                "fep.ethereum-key",
                "fep.key.pem",
                "fep.cert.pem",
                "postgres.password",
            ),
        }
        result: dict[str, tuple[Path, str]] = {}
        for role in ROLES:
            destination = self.paths.runtime / f"role-secrets-{role}.tar.gz"
            members: list[tuple[Path, str]] = []
            if role.startswith("validator-"):
                members.append((qbft / role / "key", f"qbft/{role}/key"))
            members.extend((identities / name, f"identities/{name}") for name in placements.get(role, ()))
            self._write_deterministic_tar_gz(destination, members)
            result[role] = (destination, sha256_file(destination))
        return result

    @staticmethod
    def _write_deterministic_tar_gz(destination: Path, members: Sequence[tuple[Path, str]]) -> None:
        temporary = destination.with_suffix(destination.suffix + ".tmp")
        with temporary.open("wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", compresslevel=6, mtime=0, fileobj=raw) as compressed:
                with tarfile.open(fileobj=compressed, mode="w") as archive:
                    for source, arcname in sorted(members, key=lambda item: item[1]):
                        info = archive.gettarinfo(str(source), arcname=arcname)
                        info.mtime = 0
                        info.uid = 0
                        info.gid = 0
                        info.uname = "root"
                        info.gname = "root"
                        with source.open("rb") as stream:
                            archive.addfile(info, stream)
        os.replace(temporary, destination)

    def _validate_bundle_boundaries(
        self,
        common_bundle: Path,
        role_bundles: Mapping[str, tuple[Path, str]],
    ) -> None:
        with tarfile.open(common_bundle, "r:gz") as archive:
            common_names = {item.name.removeprefix("./") for item in archive.getmembers() if item.isfile()}
        forbidden = [
            name
            for name in common_names
            if name.endswith(".ethereum-key")
            or name.endswith(".key.pem")
            or name.endswith(".password")
            or name == "identities/ca.key.pem"
            or re.fullmatch(r"qbft/validator-[1-4]/key", name)
        ]
        if forbidden:
            raise CloudExperimentError("common runtime bundle contains private key material")
        expected_private = self._expected_private_files()
        expected_archive = {
            "load": {
                "identities/admin.ethereum-key",
                "identities/device-alpha.key.pem",
                "identities/device-alpha.cert.pem",
            },
            "gateway-a": {
                "identities/gateway-a.ethereum-key",
                "identities/gateway-a.key.pem",
                "identities/gateway-a.cert.pem",
                "identities/gateway-a-ingress.key.pem",
                "identities/gateway-a-ingress.cert.pem",
            },
            "gateway-b": {
                "identities/gateway-b.ethereum-key",
                "identities/gateway-b.key.pem",
                "identities/gateway-b.cert.pem",
                "identities/gateway-b-ingress.key.pem",
                "identities/gateway-b-ingress.cert.pem",
            },
            "service": {
                "identities/fep.ethereum-key",
                "identities/fep.key.pem",
                "identities/fep.cert.pem",
                "identities/postgres.password",
            },
        }
        for role, (bundle, digest) in role_bundles.items():
            if digest != sha256_file(bundle):
                raise CloudExperimentError(f"role bundle digest mismatch for {role}")
            with tarfile.open(bundle, "r:gz") as archive:
                names = {item.name.removeprefix("./") for item in archive.getmembers() if item.isfile()}
            wanted = set(expected_archive.get(role, set()))
            if role.startswith("validator-"):
                wanted.add(f"qbft/{role}/key")
            if names != wanted:
                raise CloudExperimentError(f"role bundle boundary mismatch for {role}")
            private_names = sorted(
                name
                for name in names
                if name.endswith(".ethereum-key")
                or name.endswith(".key.pem")
                or name.endswith(".password")
                or re.fullmatch(r"qbft/validator-[1-4]/key", name)
            )
            if private_names != expected_private[role]:
                raise CloudExperimentError(f"unexpected private-key placement for {role}")

    @staticmethod
    def _expected_private_files() -> dict[str, list[str]]:
        return {
            "validator-1": ["qbft/validator-1/key"],
            "validator-2": ["qbft/validator-2/key"],
            "validator-3": ["qbft/validator-3/key"],
            "validator-4": ["qbft/validator-4/key"],
            "gateway-a": [
                "identities/gateway-a-ingress.key.pem",
                "identities/gateway-a.ethereum-key",
                "identities/gateway-a.key.pem",
            ],
            "gateway-b": [
                "identities/gateway-b-ingress.key.pem",
                "identities/gateway-b.ethereum-key",
                "identities/gateway-b.key.pem",
            ],
            "service": [
                "identities/fep.ethereum-key",
                "identities/fep.key.pem",
                "identities/postgres.password",
            ],
            "load": ["identities/admin.ethereum-key", "identities/device-alpha.key.pem"],
        }

    @staticmethod
    def _private_file_inventory_command() -> str:
        return (
            "cd /opt/intent-gateway/runtime; "
            "find . -type f \\( -name '*.key.pem' -o -name '*.ethereum-key' "
            "-o -name '*.password' -o -path './qbft/validator-*/key' \\) -printf '%P\\n' | sort"
        )

    def _load_state(self, *, required: bool = True) -> dict[str, Any] | None:
        if not self.paths.state_file.exists():
            if required:
                raise CloudExperimentError("cloud runtime state is absent")
            return None
        value = json.loads(self.paths.state_file.read_text(encoding="utf-8"))
        if value.get("project") != PROJECT_TAG or value.get("run_id") != self.run_id:
            raise CloudExperimentError("cloud runtime state belongs to another project or run")
        return value

    def _save_state(self, value: Mapping[str, Any]) -> None:
        self.paths.runtime.mkdir(parents=True, exist_ok=True)
        temporary = self.paths.state_file.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(temporary, self.paths.state_file)

    def _resource_tags(self, expires_at: str) -> dict[str, str]:
        return {
            "Tag.1.Key": "Project",
            "Tag.1.Value": PROJECT_TAG,
            "Tag.2.Key": "RunId",
            "Tag.2.Value": self.run_id,
            "Tag.3.Key": "Owner",
            "Tag.3.Value": self.owner[:64],
            "Tag.4.Key": "ExpiresAt",
            "Tag.4.Value": expires_at,
        }

    @staticmethod
    def _tag_filters(run_id: str | None) -> dict[str, str]:
        result = {"Tag.1.Key": "Project", "Tag.1.Value": PROJECT_TAG}
        if run_id:
            result.update({"Tag.2.Key": "RunId", "Tag.2.Value": run_id})
        return result

    def _name(self, suffix: str) -> str:
        return f"igw-{self.run_id}-{suffix}"[:128]

    @staticmethod
    def _public_address(state: Mapping[str, Any]) -> str:
        resources = state.get("resources", {})
        return str(
            resources.get("eip", {}).get("address")
            or resources.get("public_ip", {}).get("address")
            or ""
        )

    def _ensure_management_ssh(self, state: dict[str, Any], admin_cidr: str) -> None:
        if state.get("management_ssh_ready"):
            return
        load_group = state["resources"]["security_groups"]["load"]
        self._authorize(load_group, "tcp", "443/443", source_cidr=admin_cidr)
        # A previous, interrupted provision may already have configured sshd.  Verify the
        # private Cloud Assistant session path before issuing another mutating command.
        try:
            endpoint, port = self._management_endpoint(state)
            probe = self._ssh(
                endpoint,
                self.paths.runtime / "id_ed25519",
                "test \"$(hostname)\" = load",
                port=port,
            )
            if probe["exit_code"] == 0:
                state["management_ssh_ready"] = True
                state["management_remote_port"] = 443
                self._save_state(state)
                return
        except CloudExperimentError:
            pass
        script = (
            "set -eu\n"
            "grep -q '^Port 443$' /etc/ssh/sshd_config || printf '\\nPort 443\\n' >> /etc/ssh/sshd_config\n"
            "sshd -t\n"
            "systemctl restart ssh\n"
            "ss -ltn | grep -q ':443 '\n"
        )
        response = self.client.call(
            "ecs",
            "RunCommand",
            {
                "RegionId": self.region,
                "Type": "RunShellScript",
                "CommandContent": base64.b64encode(script.encode("utf-8")).decode("ascii"),
                "ContentEncoding": "Base64",
                "Timeout": 60,
                "InstanceId.1": state["resources"]["instances"]["load"]["instance_id"],
            },
        )
        invoke_id = str(response["InvokeId"])
        deadline = time.time() + 90
        while time.time() < deadline:
            result = self.client.call(
                "ecs",
                "DescribeInvocationResults",
                {"RegionId": self.region, "InvokeId": invoke_id},
            )
            values = result.get("Invocation", {}).get("InvocationResults", {}).get("InvocationResult", [])
            if values and str(values[0].get("InvocationStatus")) == "Success":
                state["management_ssh_ready"] = True
                state["management_remote_port"] = 443
                self._save_state(state)
                return
            if values and str(values[0].get("InvocationStatus")) in {"Failed", "Stopped"}:
                raise CloudExperimentError("Cloud Assistant could not configure management SSH")
            time.sleep(2)
        raise CloudExperimentError("Cloud Assistant management SSH configuration timed out")

    def _management_endpoint(self, state: Mapping[str, Any]) -> tuple[str, int]:
        instance_id = str(state["resources"]["instances"]["load"]["instance_id"])
        remote_port = int(state.get("management_remote_port", 443))
        local_port = 10024
        if self._port_open("127.0.0.1", local_port) and self._management_ssh_ready(local_port):
            return "127.0.0.1", local_port
        if self._port_open("127.0.0.1", local_port):
            raise CloudExperimentError("management port is occupied by an unhealthy listener")
        executable = self.root / "tmp" / "cloud" / "tools" / "ali-instance-cli.exe"
        config = Path.home() / ".aliyun" / "config.json"
        if not executable.exists() or not config.exists():
            raise CloudExperimentError("ali-instance-cli or the Alibaba CLI credential chain is unavailable")
        output = (self.paths.runtime / "session-forward.out.log").open("a", encoding="utf-8")
        error = (self.paths.runtime / "session-forward.err.log").open("a", encoding="utf-8")
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        process = subprocess.Popen(
            [
                str(executable),
                "portforward",
                "-i",
                instance_id,
                "-r",
                str(remote_port),
                "-l",
                str(local_port),
                "--region",
                self.region,
                "--profile",
                "tsc-experiment",
                "--config-path",
                str(config),
            ],
            stdout=output,
            stderr=error,
            creationflags=creation_flags,
        )
        (self.paths.runtime / "session-forward.pid").write_text(str(process.pid) + "\n", encoding="utf-8")
        deadline = time.time() + 30
        while time.time() < deadline:
            if self._port_open("127.0.0.1", local_port) and self._management_ssh_ready(local_port):
                owner = self._local_listening_pid(local_port)
                if owner is not None:
                    (self.paths.runtime / "session-forward.pid").write_text(
                        str(owner) + "\n", encoding="utf-8"
                    )
                return "127.0.0.1", local_port
            if process.poll() is not None:
                raise CloudExperimentError("ali-instance-cli exited before the management tunnel was ready")
            time.sleep(0.5)
        raise CloudExperimentError("session-manager port forward did not become ready")

    def _management_ssh_ready(self, local_port: int) -> bool:
        key = self.paths.runtime / "id_ed25519"
        if not key.exists():
            return False
        try:
            completed = subprocess.run(
                [
                    "ssh",
                    "-i",
                    str(key),
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    f"UserKnownHostsFile={self.paths.runtime / 'known_hosts'}",
                    "-o",
                    "ConnectTimeout=10",
                    "-o",
                    "LogLevel=ERROR",
                    "-p",
                    str(local_port),
                    "root@127.0.0.1",
                    "true",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return completed.returncode == 0

    @staticmethod
    def _port_open(host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            return False

    def _client_token(self, purpose: str) -> str:
        return hashlib.sha256(f"{PROJECT_TAG}|{self.run_id}|{purpose}".encode("utf-8")).hexdigest()
