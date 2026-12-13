from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

from .models import ObservedRequest


REQUEST_LINE_RE = re.compile(r"^(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+(?P<protocol>HTTP/\d(?:\.\d)?)$")


def parse_raw_http(raw: str) -> tuple[str, str, str, dict[str, str], dict[str, Any]]:
    header_text, _, body_text = raw.replace("\r\n", "\n").partition("\n\n")
    lines = [line for line in header_text.split("\n") if line.strip()]
    if not lines:
        raise ValueError("empty HTTP trace")

    match = REQUEST_LINE_RE.match(lines[0].strip())
    if not match:
        raise ValueError(f"invalid request line: {lines[0]}")

    method = match.group("method")
    target = match.group("target")
    protocol = match.group("protocol")
    parsed_target = urlparse(target)
    path = parsed_target.path or target

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip()] = value.strip()

    body: dict[str, Any] = {}
    if parsed_target.query:
        body.update({key: values[-1] for key, values in parse_qs(parsed_target.query).items()})

    if body_text.strip():
        try:
            parsed_body = json.loads(body_text)
            if isinstance(parsed_body, dict):
                body.update(parsed_body)
            else:
                body["payload"] = parsed_body
        except json.JSONDecodeError:
            body["payload"] = body_text.strip()

    return method, path, protocol, headers, body


def parse_trace_record(record: dict[str, Any]) -> ObservedRequest:
    method, path, protocol, headers, body = parse_raw_http(record["raw_request"])
    body.update(record.get("body_overrides", {}))
    return ObservedRequest(
        request_id=str(record["request_id"]),
        timestamp=float(record.get("timestamp", 0.0)),
        src_ip=str(record.get("src_ip", "")),
        dst_ip=str(record.get("dst_ip", "")),
        method=method,
        path=path,
        protocol=protocol,
        headers=headers,
        body=body,
        raw=record["raw_request"],
        encrypted=bool(record.get("encrypted", False)),
        scenario=str(record.get("scenario", "")),
        expected_intent=str(record.get("label", "")),
        expected_allowed=bool(record.get("expected_allowed", True)),
        attack=str(record.get("attack", "normal")),
        duplicate_of=record.get("duplicate_of"),
        observation_mode=str(record.get("observation_mode", "inline_plaintext")),
        authenticated_device_id=str(record.get("authenticated_device_id", "")),
        authenticated_service_id=str(record.get("authenticated_service_id", "")),
        authenticated_network_binding=str(record.get("authenticated_network_binding", "")),
        authenticated_nonce=str(record.get("authenticated_nonce", "")),
        authenticated_session_epoch=int(record.get("authenticated_session_epoch", 0)),
        request_counter=int(record.get("request_counter", 0)),
    )


def load_jsonl(path: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                records.append(json.loads(line))
    return records
