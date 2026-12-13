from __future__ import annotations

import intent_gateway.durable as durable
from intent_gateway.durable import PostgreSQLDurableStore


class SerializationFailure(RuntimeError):
    sqlstate = "40001"


class FakeCursor:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def execute(self, *_args):
        return None


class FakeConnection:
    def __init__(self, factory):
        self.factory = factory

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        if self.factory.commits == 0:
            self.factory.commits += 1
            raise SerializationFailure("serialization pivot")
        self.factory.commits += 1
        return False

    def cursor(self):
        return FakeCursor()


class FakeFactory:
    def __init__(self):
        self.connections = 0
        self.commits = 0

    def __call__(self):
        self.connections += 1
        return FakeConnection(self)


def test_postgresql_mutation_retries_commit_serialization_failure(monkeypatch):
    factory = FakeFactory()
    monkeypatch.setattr(durable.time, "sleep", lambda _seconds: None)
    store = PostgreSQLDurableStore(factory, serialization_retries=3)
    invocations = []

    result = store._run_serializable(
        lambda _cursor: invocations.append("called") or "persisted",
        "test mutation",
    )

    assert result == "persisted"
    assert factory.connections == 2
    assert factory.commits == 2
    assert invocations == ["called", "called"]
