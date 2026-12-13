from collections import Counter, defaultdict

from experiments.generate_protocol_workload import KNOWN_INTENTS, generate_ambiguity_records, generate_records


def test_protocol_workload_has_exact_planned_counts():
    records = generate_records()

    assert len(records) == 12_000
    assert Counter(row["intent"] for row in records) == {
        **{intent: 2_000 for intent in KNOWN_INTENTS},
        "UNKNOWN": 2_000,
    }
    assert Counter(row["split"] for row in records) == {
        "train": 6_000,
        "calibration": 2_000,
        "test": 4_000,
    }


def test_protocol_workload_groups_do_not_cross_splits():
    splits_by_group = defaultdict(set)
    for row in generate_records():
        splits_by_group[row["group_id"]].add(row["split"])

    assert all(len(splits) == 1 for splits in splits_by_group.values())


def test_protocol_workload_is_deterministic_and_contains_both_protocols():
    first = generate_records(20260711)
    second = generate_records(20260711)

    assert first == second
    assert {row["protocol"] for row in first} == {"MODBUS_TCP", "MQTT"}
    assert all("service_scope" not in row and "risk_tier" not in row for row in first)


def test_ambiguity_workload_has_four_balanced_preregistered_families():
    records = generate_ambiguity_records()

    assert len(records) == 200
    assert Counter(row["family"] for row in records) == {
        "modbus_function_schema_conflict": 50,
        "mqtt_topic_payload_conflict": 50,
        "truncated_protocol_evidence": 50,
        "vendor_extension_alias": 50,
    }
    assert all(row["policy_conflict"] and len(row["plausible_intents"]) == 2 for row in records)
    assert generate_ambiguity_records() == generate_ambiguity_records()
