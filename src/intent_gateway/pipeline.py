from __future__ import annotations

import hashlib
import json

from .idempotency import canonical_request_hash
from .models import ChainAction, IntentPrediction, ObservedRequest, PolicyDecision


def build_chain_action(
    request: ObservedRequest,
    prediction: IntentPrediction,
    decision: PolicyDecision,
    privacy_mode: str = "hash_anchor",
) -> ChainAction:
    payload = json.dumps(request.body, sort_keys=True, separators=(",", ":"))
    digest = "0x" + hashlib.sha256(payload.encode("utf-8")).hexdigest()
    request_hash = canonical_request_hash(request, prediction)
    idempotency_key = request_hash
    uri = "offchain://" + request.request_id

    exposed_fields = 1 if privacy_mode == "hash_anchor" else max(1, len(request.body))
    action_type = "record_audit" if not decision.allowed or prediction.label == "SECURITY_ALERT" else "anchor_access_decision"
    return ChainAction(
        action_type=action_type,
        intent=prediction.label,
        service=decision.service,
        device_address=request.device_address,
        digest=digest,
        uri=uri,
        required_level=decision.required_level,
        idempotency_key=idempotency_key,
        request_id=request.request_id,
        privacy_mode=privacy_mode,
        exposed_fields=exposed_fields,
        device_id=request.device_id,
        service_id=request.service_id,
        policy_version=decision.policy_version,
        request_hash=request_hash,
    )
