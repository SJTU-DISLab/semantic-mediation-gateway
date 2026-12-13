from intent_gateway.idempotency import IdempotencyCache, canonical_request_hash
from intent_gateway.intent import HybridIntentClassifier, RuleIntentClassifier, TokenCentroidClassifier
from intent_gateway.models import IntentPrediction, ObservedRequest
from intent_gateway.pipeline import build_chain_action
from intent_gateway.policy import DeviceProfile, PolicyEngine


DEVICE = "0x0000000000000000000000000000000000000001"


def make_request(path="/api/image/upload", label="WRITE_DIGEST", auth_level=2):
    return ObservedRequest(
        request_id="req-1",
        timestamp=1.0,
        src_ip="192.168.1.2",
        dst_ip="10.0.0.10",
        method="POST",
        path=path,
        protocol="HTTP/1.1",
        headers={"Host": "private-cloud.local"},
        body={"device_address": DEVICE, "auth_level": auth_level, "image": "abc"},
        raw="",
        expected_intent=label,
    )


def test_rule_classifier_matches_exact_route():
    prediction = RuleIntentClassifier(strict=True).predict(make_request())
    assert prediction.label == "WRITE_DIGEST"
    assert prediction.confidence > 0.9


def test_hybrid_classifier_uses_learning_for_versioned_route():
    training = [
        make_request("/api/image/upload", "WRITE_DIGEST"),
        make_request("/api/supply/transfer", "ASSET_TRANSFER", 3),
    ]
    learning = TokenCentroidClassifier().fit(training)
    classifier = HybridIntentClassifier(learning)

    prediction = classifier.predict(make_request("/api/v2/image/upload", "WRITE_DIGEST"))

    assert prediction.label == "WRITE_DIGEST"


def test_policy_and_action_building():
    request = make_request()
    prediction = IntentPrediction("WRITE_DIGEST", 0.99, "test")
    policy = PolicyEngine({DEVICE: DeviceProfile(level=3, services=frozenset(["data-anchor"]))})
    decision = policy.evaluate(request, prediction)
    action = build_chain_action(request, prediction, decision)

    assert decision.allowed
    assert action.service == "data-anchor"
    assert action.digest.startswith("0x")
    assert len(action.digest) == 66


def test_policy_rejects_network_binding_mismatch():
    request = make_request()
    request.body["network_binding"] = "cell-a/port-7"
    prediction = IntentPrediction("WRITE_DIGEST", 0.99, "test")
    policy = PolicyEngine(
        {DEVICE: DeviceProfile(level=3, services=frozenset(["data-anchor"]), network_binding="cell-a/port-8")}
    )

    decision = policy.evaluate(request, prediction)

    assert not decision.allowed
    assert decision.reason == "network_binding_mismatch"


def test_policy_rejects_stale_session_epoch():
    request = make_request()
    request.body["session_epoch"] = 2
    prediction = IntentPrediction("WRITE_DIGEST", 0.99, "test")
    policy = PolicyEngine(
        {DEVICE: DeviceProfile(level=3, services=frozenset(["data-anchor"]), revocation_epoch=2)}
    )

    decision = policy.evaluate(request, prediction)

    assert not decision.allowed
    assert decision.reason == "stale_session_epoch"


def test_idempotency_cache_rejects_replay():
    request = make_request()
    prediction = IntentPrediction("WRITE_DIGEST", 0.99, "test")
    key = canonical_request_hash(request, prediction)
    cache = IdempotencyCache()

    assert cache.claim(key)
    assert not cache.claim(key)
