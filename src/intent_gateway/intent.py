from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from typing import Iterable, Sequence

import numpy as np

from .models import (
    ASSET_TRANSFER,
    AUTH_CHECK,
    COMMAND_EXECUTION,
    DATA_UPLOAD,
    DEVICE_ADMISSION,
    INTEGRITY_QUERY,
    SECURITY_ALERT,
    SERVICE_ACCESS,
    UNKNOWN_INTENT,
    WRITE_DIGEST,
    IntentPrediction,
    ObservedRequest,
)
from .protocol import LABEL_BEARING_FIELDS, IntentAssessment, OperationEnvelope, ProtocolObservation


EXACT_RULES = {
    ("POST", "/api/zt/device/register"): DEVICE_ADMISSION,
    ("POST", "/api/zt/device/admit"): DEVICE_ADMISSION,
    ("GET", "/api/zt/service/access"): SERVICE_ACCESS,
    ("POST", "/api/zt/service/access"): SERVICE_ACCESS,
    ("POST", "/api/zt/command/execute"): COMMAND_EXECUTION,
    ("POST", "/api/zt/data/upload"): DATA_UPLOAD,
    ("POST", "/api/zt/security/alert"): SECURITY_ALERT,
    ("POST", "/api/device/connect"): AUTH_CHECK,
    ("GET", "/api/device/check"): AUTH_CHECK,
    ("POST", "/api/image/upload"): WRITE_DIGEST,
    ("POST", "/api/data/anchor"): WRITE_DIGEST,
    ("GET", "/api/image/lists"): INTEGRITY_QUERY,
    ("GET", "/api/data/verify"): INTEGRITY_QUERY,
    ("POST", "/api/supply/transfer"): ASSET_TRANSFER,
    ("POST", "/api/asset/transfer"): ASSET_TRANSFER,
}


class DeclaredIntentRecognizer:
    """Explicit-integration control; declaration never enters observation features.

    The caller selects the intent. The normal policy, risk guard, certificate,
    reservation, FEP, and finalization still apply.
    """

    def __init__(self, intent: str):
        if intent not in set(EXACT_RULES.values()):
            raise ValueError("unsupported declared intent")
        self.intent = intent

    def assess(self, observation: ProtocolObservation) -> IntentAssessment:
        return IntentAssessment((self.intent,), {self.intent: 1.0}, 0.0,
                                "explicit-declaration", "deterministic", "explicit-declaration")

LOOSE_PATTERNS = [
    (re.compile(r"/zt/device/(register|admit)"), DEVICE_ADMISSION),
    (re.compile(r"/zt/service/access"), SERVICE_ACCESS),
    (re.compile(r"/zt/command/(execute|run)"), COMMAND_EXECUTION),
    (re.compile(r"/zt/data/(upload|anchor)"), DATA_UPLOAD),
    (re.compile(r"/zt/security/(alert|scan)"), SECURITY_ALERT),
    (re.compile(r"/device/(connect|check)"), AUTH_CHECK),
    (re.compile(r"/(image|data)/(upload|anchor)"), WRITE_DIGEST),
    (re.compile(r"/(image|data)/(lists|verify)"), INTEGRITY_QUERY),
    (re.compile(r"/(supply|asset)/transfer"), ASSET_TRANSFER),
]


def tokenize_request(request: ObservedRequest) -> list[str]:
    body_text = " ".join(
        f"{key}:{value}" for key, value in sorted(request.body.items()) if key.lower() not in LABEL_BEARING_FIELDS
    )
    text = " ".join(
        [
            request.method,
            request.path,
            body_text,
            " ".join(f"{key}:{value}" for key, value in request.headers.items() if key.startswith("X-")),
        ]
    ).lower()
    return re.findall(r"[a-z0-9_]+", text)


class RuleIntentClassifier:
    def __init__(self, strict: bool = True):
        self.strict = strict

    def predict(self, request: ObservedRequest) -> IntentPrediction:
        label = EXACT_RULES.get((request.method, request.path))
        if label:
            return IntentPrediction(label=label, confidence=0.99, source="rule_exact", candidates={label: 0.99})

        if not self.strict:
            for pattern, pattern_label in LOOSE_PATTERNS:
                if pattern.search(request.path):
                    return IntentPrediction(
                        label=pattern_label,
                        confidence=0.82,
                        source="rule_pattern",
                        candidates={pattern_label: 0.82},
                    )

        return IntentPrediction(label=UNKNOWN_INTENT, confidence=0.0, source="rule_miss", candidates={})


class TokenCentroidClassifier:
    def __init__(self, min_score: float = 0.35, min_margin: float = 0.03):
        self.centroids: dict[str, Counter[str]] = {}
        self.norms: dict[str, float] = {}
        self.min_score = float(min_score)
        self.min_margin = float(min_margin)

    def fit(self, requests: Iterable[ObservedRequest]) -> "TokenCentroidClassifier":
        grouped: dict[str, Counter[str]] = defaultdict(Counter)
        for request in requests:
            if request.expected_intent == UNKNOWN_INTENT:
                continue
            grouped[request.expected_intent].update(tokenize_request(request))

        self.centroids = dict(grouped)
        self.norms = {label: self._norm(counter) for label, counter in self.centroids.items()}
        return self

    def predict(self, request: ObservedRequest) -> IntentPrediction:
        vector = Counter(tokenize_request(request))
        vector_norm = self._norm(vector)
        if vector_norm == 0 or not self.centroids:
            return IntentPrediction(label=UNKNOWN_INTENT, confidence=0.0, source="learning_empty")

        scores = {
            label: self._cosine(vector, centroid, vector_norm, self.norms[label])
            for label, centroid in self.centroids.items()
        }
        ranked = sorted(scores.items(), key=lambda item: item[1], reverse=True)
        label, score = ranked[0]
        runner_up = ranked[1][1] if len(ranked) > 1 else 0.0
        if score < self.min_score or score - runner_up < self.min_margin:
            label = UNKNOWN_INTENT
        return IntentPrediction(label=label, confidence=float(score), source="learning_centroid", candidates=scores)

    @staticmethod
    def _norm(counter: Counter[str]) -> float:
        return math.sqrt(sum(value * value for value in counter.values()))

    @staticmethod
    def _cosine(left: Counter[str], right: Counter[str], left_norm: float, right_norm: float) -> float:
        if left_norm == 0 or right_norm == 0:
            return 0.0
        dot = sum(value * right.get(key, 0) for key, value in left.items())
        return dot / (left_norm * right_norm)


class HybridIntentClassifier:
    def __init__(self, learning: TokenCentroidClassifier, threshold: float = 0.9):
        self.rules = RuleIntentClassifier(strict=False)
        self.learning = learning
        self.threshold = threshold

    def predict(self, request: ObservedRequest) -> IntentPrediction:
        rule_prediction = self.rules.predict(request)
        if rule_prediction.label != UNKNOWN_INTENT and rule_prediction.confidence >= self.threshold:
            return rule_prediction

        learned = self.learning.predict(request)
        if learned.label != UNKNOWN_INTENT:
            learned.source = "hybrid_" + learned.source
            return learned
        return rule_prediction


class GroundTruthClassifier:
    def predict(self, request: ObservedRequest) -> IntentPrediction:
        return IntentPrediction(label=request.expected_intent, confidence=1.0, source="explicit_sdk")


class MiddlewareRegistryClassifier:
    def __init__(self):
        self.rules = RuleIntentClassifier(strict=False)

    def predict(self, request: ObservedRequest) -> IntentPrediction:
        prediction = self.rules.predict(request)
        if request.encrypted and prediction.source != "rule_exact":
            return IntentPrediction(label=UNKNOWN_INTENT, confidence=0.0, source="middleware_metadata_miss")
        prediction.source = "middleware_registry"
        prediction.confidence = min(prediction.confidence, 0.9)
        return prediction


def tokenize_subject(subject: ObservedRequest | OperationEnvelope | ProtocolObservation) -> list[str]:
    if isinstance(subject, ObservedRequest):
        return tokenize_request(subject)
    observation = ProtocolObservation.from_envelope(subject) if isinstance(subject, OperationEnvelope) else subject
    text = " ".join(
        [
            observation.protocol,
            observation.function,
            observation.resource,
            observation.topic,
            observation.payload_schema,
            " ".join(observation.payload_fields),
            " ".join(observation.payload_values),
        ]
    ).lower()
    return re.findall(r"[a-z0-9_]+", text)


class RuleIntentRecognizer:
    """Protocol-aware deterministic recognizer with an intent-set interface."""

    model_version = "rules-v1"
    calibration_version = "deterministic"

    def __init__(self, strict_http: bool = False):
        self.http = RuleIntentClassifier(strict=strict_http)

    def assess(self, subject: ObservedRequest | OperationEnvelope | ProtocolObservation) -> IntentAssessment:
        if isinstance(subject, ObservedRequest):
            prediction = self.http.predict(subject)
            label = prediction.label
            score = prediction.confidence
            source = prediction.source
        else:
            observation = ProtocolObservation.from_envelope(subject) if isinstance(subject, OperationEnvelope) else subject
            label, score, source = self._protocol_rule(observation)
        candidates = () if label == UNKNOWN_INTENT else (label,)
        scores = {} if label == UNKNOWN_INTENT else {label: score}
        return IntentAssessment(
            candidates=candidates,
            scores=scores,
            ood_score=1.0 if label == UNKNOWN_INTENT else 0.0,
            model_version=self.model_version,
            calibration_version=self.calibration_version,
            source=source,
        )

    def predict(self, subject: ObservedRequest | OperationEnvelope | ProtocolObservation) -> IntentPrediction:
        assessment = self.assess(subject)
        return IntentPrediction(
            label=assessment.label,
            confidence=assessment.confidence,
            source=assessment.source,
            candidates=dict(assessment.scores),
        )

    @staticmethod
    def _protocol_rule(observation: ProtocolObservation) -> tuple[str, float, str]:
        protocol = observation.protocol.strip().lower()
        function = observation.function.strip().lower().replace("-", "_")
        if protocol in {"modbus", "modbus/tcp", "modbus_tcp"}:
            aliases = {
                "read_coils": 1,
                "read_discrete_inputs": 2,
                "read_holding_registers": 3,
                "read_input_registers": 4,
                "write_single_coil": 5,
                "write_single_register": 6,
                "write_multiple_coils": 15,
                "write_multiple_registers": 16,
            }
            try:
                code = int(function[2:], 10) if function.startswith("fc") else int(function, 0)
            except ValueError:
                code = aliases.get(function, -1)
            if code in {1, 2, 3, 4}:
                return SERVICE_ACCESS, 0.995, "rule_modbus_read"
            if code in {5, 6, 15, 16}:
                return COMMAND_EXECUTION, 0.995, "rule_modbus_write"
            return UNKNOWN_INTENT, 0.0, "rule_modbus_unknown"

        if protocol in {"mqtt", "mqtt3", "mqtt3.1.1"}:
            topic = str(observation.topic or observation.resource).strip("/")
            segments = topic.split("/")
            if segments and segments[0] == "admission":
                return DEVICE_ADMISSION, 0.995, "rule_mqtt_admission"
            if segments and segments[0] == "telemetry" and len(segments) >= 2:
                return DATA_UPLOAD, 0.995, "rule_mqtt_telemetry"
            if len(segments) >= 3 and segments[0] == "maintenance" and segments[-1] == "command":
                return COMMAND_EXECUTION, 0.995, "rule_mqtt_command"
            if len(segments) >= 3 and segments[0] == "security" and segments[-1] == "alert":
                return SECURITY_ALERT, 0.995, "rule_mqtt_security"
            if function == "connect" and (observation.topic or observation.resource):
                return DEVICE_ADMISSION, 0.99, "rule_mqtt_connect"
            return UNKNOWN_INTENT, 0.0, "rule_mqtt_unknown"

        return UNKNOWN_INTENT, 0.0, "rule_protocol_unknown"


class LogisticMondrianConformal:
    """CPU-only class-balanced softmax model with Mondrian split conformal sets.

    The implementation deliberately keeps the model transparent and dependency
    light.  Calibration examples are never used to fit the token vocabulary or
    classifier weights.
    """

    def __init__(
        self,
        alpha: float = 0.05,
        learning_rate: float = 0.25,
        epochs: int = 250,
        l2: float = 1e-4,
        max_features: int = 4096,
        min_token_count: int = 1,
        model_version: str = "logistic-bow-v1",
    ):
        if not 0.0 < alpha < 1.0:
            raise ValueError("alpha must be between zero and one")
        self.alpha = float(alpha)
        self.learning_rate = float(learning_rate)
        self.epochs = int(epochs)
        self.l2 = float(l2)
        self.max_features = int(max_features)
        self.min_token_count = int(min_token_count)
        self.model_version = model_version
        self.calibration_version = "uncalibrated"
        self.labels: tuple[str, ...] = ()
        self.vocabulary: dict[str, int] = {}
        self.weights = np.zeros((0, 0), dtype=np.float64)
        self.bias = np.zeros(0, dtype=np.float64)
        self.thresholds: dict[str, float] = {}

    def fit(
        self,
        requests: Iterable[ObservedRequest | OperationEnvelope | ProtocolObservation],
        labels: Sequence[str] | None = None,
    ) -> "LogisticMondrianConformal":
        examples = list(requests)
        if labels is None and not all(isinstance(item, ObservedRequest) for item in examples):
            raise ValueError("explicit labels are required for protocol observations")
        targets = list(labels) if labels is not None else [item.expected_intent for item in examples]  # type: ignore[union-attr]
        if len(examples) != len(targets):
            raise ValueError("requests and labels must have equal length")
        filtered = [(item, label) for item, label in zip(examples, targets) if label != UNKNOWN_INTENT]
        if not filtered:
            raise ValueError("at least one non-UNKNOWN training example is required")

        counts: Counter[str] = Counter()
        for item, _ in filtered:
            counts.update(set(tokenize_subject(item)))
        ranked = sorted(
            ((token, count) for token, count in counts.items() if count >= self.min_token_count),
            key=lambda pair: (-pair[1], pair[0]),
        )[: self.max_features]
        self.vocabulary = {token: index for index, (token, _) in enumerate(ranked)}
        self.labels = tuple(sorted({label for _, label in filtered}))
        if not self.vocabulary or len(self.labels) < 2:
            raise ValueError("training requires a non-empty vocabulary and at least two classes")

        x = self._matrix([item for item, _ in filtered])
        target_indices = np.asarray([self.labels.index(label) for _, label in filtered], dtype=np.int64)
        y = np.eye(len(self.labels), dtype=np.float64)[target_indices]
        class_counts = np.bincount(target_indices, minlength=len(self.labels)).astype(np.float64)
        sample_weights = len(filtered) / (len(self.labels) * class_counts[target_indices])
        normalizer = float(sample_weights.sum())

        self.weights = np.zeros((x.shape[1], len(self.labels)), dtype=np.float64)
        self.bias = np.zeros(len(self.labels), dtype=np.float64)
        for epoch in range(self.epochs):
            probabilities = self._softmax(x @ self.weights + self.bias)
            error = (probabilities - y) * sample_weights[:, None]
            weight_gradient = x.T @ error / normalizer + self.l2 * self.weights
            bias_gradient = error.sum(axis=0) / normalizer
            rate = self.learning_rate / math.sqrt(1.0 + epoch / 25.0)
            self.weights -= rate * weight_gradient
            self.bias -= rate * bias_gradient
        self.thresholds.clear()
        self.calibration_version = "uncalibrated"
        return self

    def calibrate(
        self,
        requests: Iterable[ObservedRequest | OperationEnvelope | ProtocolObservation],
        labels: Sequence[str] | None = None,
        version: str = "mondrian-split-v1",
    ) -> "LogisticMondrianConformal":
        self._require_fit()
        examples = list(requests)
        if labels is None and not all(isinstance(item, ObservedRequest) for item in examples):
            raise ValueError("explicit labels are required for protocol observations")
        targets = list(labels) if labels is not None else [item.expected_intent for item in examples]  # type: ignore[union-attr]
        if len(examples) != len(targets):
            raise ValueError("requests and labels must have equal length")
        probabilities = self._probabilities(examples)
        grouped: dict[str, list[float]] = defaultdict(list)
        for row, label in zip(probabilities, targets):
            if label in self.labels:
                grouped[label].append(1.0 - float(row[self.labels.index(label)]))
        missing = [label for label in self.labels if not grouped[label]]
        if missing:
            raise ValueError(f"calibration examples missing classes: {', '.join(missing)}")
        self.thresholds = {label: self._conformal_quantile(values) for label, values in grouped.items()}
        self.calibration_version = version
        return self

    def assess(self, subject: ObservedRequest | OperationEnvelope | ProtocolObservation) -> IntentAssessment:
        self._require_calibrated()
        probabilities = self._probabilities([subject])[0]
        scores = {label: float(probabilities[index]) for index, label in enumerate(self.labels)}
        candidates = tuple(
            label for label in self.labels if 1.0 - scores[label] <= self.thresholds[label] + 1e-12
        )
        if candidates:
            ood_score = 0.0
        else:
            ood_score = min(1.0, min(1.0 - scores[label] - self.thresholds[label] for label in self.labels))
        return IntentAssessment(
            candidates=candidates,
            scores=scores,
            ood_score=float(max(0.0, ood_score)),
            model_version=self.model_version,
            calibration_version=self.calibration_version,
            source="logistic_mondrian",
        )

    def predict(self, subject: ObservedRequest | OperationEnvelope | ProtocolObservation) -> IntentPrediction:
        assessment = self.assess(subject)
        if assessment.candidates:
            label = max(assessment.candidates, key=lambda item: assessment.scores[item])
        else:
            label = UNKNOWN_INTENT
        return IntentPrediction(label, assessment.confidence, assessment.source, dict(assessment.scores))

    def assess_top1(self, subject: ObservedRequest | OperationEnvelope | ProtocolObservation) -> IntentAssessment:
        self._require_fit()
        probabilities = self._probabilities([subject])[0]
        scores = {label: float(probabilities[index]) for index, label in enumerate(self.labels)}
        label = max(scores, key=scores.get)
        return IntentAssessment(
            candidates=(label,),
            scores=scores,
            ood_score=1.0 - scores[label],
            model_version=self.model_version,
            calibration_version="top1",
            source="logistic_top1",
        )

    def assess_probability_threshold(
        self,
        subject: ObservedRequest | OperationEnvelope | ProtocolObservation,
        threshold: float = 0.8,
    ) -> IntentAssessment:
        if not 0.0 < threshold < 1.0:
            raise ValueError("probability threshold must be between zero and one")
        top1 = self.assess_top1(subject)
        label = top1.candidates[0]
        candidates = (label,) if top1.scores[label] >= threshold else ()
        return IntentAssessment(
            candidates=candidates,
            scores=top1.scores,
            ood_score=1.0 - top1.scores[label],
            model_version=self.model_version,
            calibration_version=f"probability-threshold-{threshold:.3f}",
            source="logistic_probability_threshold",
        )

    def _matrix(self, subjects: Sequence[ObservedRequest | OperationEnvelope | ProtocolObservation]) -> np.ndarray:
        matrix = np.zeros((len(subjects), len(self.vocabulary)), dtype=np.float64)
        for row, subject in enumerate(subjects):
            token_counts = Counter(tokenize_subject(subject))
            for token, count in token_counts.items():
                index = self.vocabulary.get(token)
                if index is not None:
                    matrix[row, index] = math.log1p(count)
            norm = np.linalg.norm(matrix[row])
            if norm:
                matrix[row] /= norm
        return matrix

    def _probabilities(self, subjects: Sequence[ObservedRequest | OperationEnvelope | ProtocolObservation]) -> np.ndarray:
        self._require_fit()
        return self._softmax(self._matrix(subjects) @ self.weights + self.bias)

    @staticmethod
    def _softmax(logits: np.ndarray) -> np.ndarray:
        shifted = logits - logits.max(axis=1, keepdims=True)
        exp = np.exp(shifted)
        return exp / exp.sum(axis=1, keepdims=True)

    def _conformal_quantile(self, values: Sequence[float]) -> float:
        ordered = sorted(float(value) for value in values)
        rank = math.ceil((len(ordered) + 1) * (1.0 - self.alpha))
        return ordered[min(len(ordered), rank) - 1]

    def _require_fit(self) -> None:
        if not self.labels or not self.vocabulary:
            raise RuntimeError("classifier has not been fitted")

    def _require_calibrated(self) -> None:
        self._require_fit()
        if set(self.thresholds) != set(self.labels):
            raise RuntimeError("classifier has not been calibrated")


ConformalIntentRecognizer = LogisticMondrianConformal
