from __future__ import annotations

import hashlib
import json
import threading

from .models import ChainAction, IntentPrediction, ObservedRequest


class IdempotencyCache:
    def __init__(self):
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def contains(self, key: str) -> bool:
        with self._lock:
            return key in self._seen

    def insert(self, key: str) -> None:
        with self._lock:
            self._seen.add(key)

    def claim(self, key: str) -> bool:
        with self._lock:
            if key in self._seen:
                return False
            self._seen.add(key)
            return True


def canonical_request_hash(request: ObservedRequest, prediction: IntentPrediction | None = None) -> str:
    """Return a domain-separated request key independent of classifier output.

    The key deliberately excludes the predicted intent: two gateways that classify
    the same authenticated request differently must still contend for one key.
    """

    non_authoritative_fields = {
        "credential_hash",
        "policy_version",
        "required_trust_level",
        "nonce",
        "session_epoch",
        "trust_level",
    }
    operation_body = {key: value for key, value in request.body.items() if key not in non_authoritative_fields}
    canonical_body = json.dumps(operation_body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    envelope = {
        "domain": "zt-intent-gateway/request/v2",
        "device_id": (request.authenticated_identity or request.device_id).lower(),
        "service_id": request.service_id,
        "method": request.method,
        "path": request.path,
        "body_sha256": hashlib.sha256(canonical_body.encode("utf-8")).hexdigest(),
        "session_epoch": request.session_epoch,
        "request_counter": request.request_counter,
        "nonce": request.nonce,
    }
    digest_input = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "0x" + hashlib.sha256(digest_input.encode("utf-8")).hexdigest()


def action_hash(action: ChainAction) -> str:
    digest_input = "|".join(
        [
            action.action_type,
            action.service,
            action.device_address.lower(),
            action.digest,
            action.uri,
            str(action.required_level),
            action.idempotency_key,
        ]
    )
    return "0x" + hashlib.sha256(digest_input.encode("utf-8")).hexdigest()
