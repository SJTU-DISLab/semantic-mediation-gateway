from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol

from .protocol import AdmissionState, ExecutionReceipt, canonical_json, sha256_hex


class DurableStoreError(RuntimeError):
    pass


class AdmissionConflict(DurableStoreError):
    pass


class StaleFence(DurableStoreError):
    pass


class DuplicateAdmission(DurableStoreError):
    pass


@dataclass(frozen=True, slots=True)
class AdmissionRecord:
    operation_key: str
    request_hash: str
    scope: str
    fence: int
    state: AdmissionState
    backend_status: str
    response_hash: str
    receipt: ExecutionReceipt | None
    created_at: float
    updated_at: float


@dataclass(frozen=True, slots=True)
class AdmissionResult:
    record: AdmissionRecord
    inserted: bool


@dataclass(frozen=True, slots=True)
class OutboxRecord:
    event_id: str
    event_type: str
    operation_key: str
    payload: Mapping[str, Any]
    created_at: float


class DurableStore(Protocol):
    def admit(self, operation_key: str, request_hash: str, scope: str, fence: int) -> AdmissionResult: ...

    def get_admission(self, operation_key: str) -> AdmissionRecord | None: ...

    def mark_forwarded(self, operation_key: str, response_hash: str) -> AdmissionRecord: ...

    def save_receipt(self, receipt: ExecutionReceipt, *, response: bytes | None = None) -> AdmissionRecord: ...

    def get_response(self, operation_key: str) -> bytes | None: ...

    def mark_uncertain(self, operation_key: str, backend_status: str = "UNCERTAIN") -> AdmissionRecord: ...

    def pending_admissions(self) -> tuple[AdmissionRecord, ...]: ...

    def enqueue_outbox(self, event_type: str, operation_key: str, payload: Mapping[str, Any]) -> str: ...

    def pending_outbox(self, limit: int = 100) -> tuple[OutboxRecord, ...]: ...

    def ack_outbox(self, event_id: str) -> None: ...


SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS scope_fences (
    scope TEXT PRIMARY KEY,
    max_fence INTEGER NOT NULL CHECK (max_fence >= 0)
);
CREATE TABLE IF NOT EXISTS admissions (
    operation_key TEXT PRIMARY KEY,
    request_hash TEXT NOT NULL,
    scope TEXT NOT NULL,
    fence INTEGER NOT NULL CHECK (fence >= 0),
    state TEXT NOT NULL,
    backend_status TEXT NOT NULL DEFAULT '',
    response_hash TEXT NOT NULL DEFAULT '',
    receipt_json TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS admissions_state_idx ON admissions(state);
CREATE TABLE IF NOT EXISTS backend_responses (
    operation_key TEXT PRIMARY KEY REFERENCES admissions(operation_key),
    response_hex TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS gateway_outbox (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    operation_key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS gateway_outbox_created_idx ON gateway_outbox(created_at);
"""


POSTGRESQL_SCHEMA = """
CREATE TABLE IF NOT EXISTS scope_fences (
    scope TEXT PRIMARY KEY,
    max_fence BIGINT NOT NULL CHECK (max_fence >= 0)
);
CREATE TABLE IF NOT EXISTS admissions (
    operation_key TEXT PRIMARY KEY,
    request_hash TEXT NOT NULL,
    scope TEXT NOT NULL,
    fence BIGINT NOT NULL CHECK (fence >= 0),
    state TEXT NOT NULL,
    backend_status TEXT NOT NULL DEFAULT '',
    response_hash TEXT NOT NULL DEFAULT '',
    receipt_json JSONB,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS admissions_state_idx ON admissions(state);
CREATE TABLE IF NOT EXISTS backend_responses (
    operation_key TEXT PRIMARY KEY REFERENCES admissions(operation_key),
    response_hex TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS gateway_outbox (
    event_id UUID PRIMARY KEY,
    event_type TEXT NOT NULL,
    operation_key TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS gateway_outbox_created_idx ON gateway_outbox(created_at);
"""


class SQLiteDurableStore:
    """Crash-durable local store with the same transaction boundary as PostgreSQL."""

    def __init__(self, path: str | Path = ":memory:", *, clock=time.time):
        self.path = str(path)
        self._clock = clock
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._connection.execute("PRAGMA foreign_keys=ON")
        self._connection.execute("PRAGMA busy_timeout=5000")
        if self.path != ":memory:":
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=FULL")
        self._connection.executescript(SQLITE_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def admit(self, operation_key: str, request_hash: str, scope: str, fence: int) -> AdmissionResult:
        if not operation_key or not request_hash or not scope or fence < 0:
            raise ValueError("operation key, request hash, scope, and a non-negative fence are required")
        now = float(self._clock())
        with self._transaction() as connection:
            existing_row = connection.execute(
                "SELECT * FROM admissions WHERE operation_key=?", (operation_key,)
            ).fetchone()
            if existing_row:
                existing = self._admission_from_row(existing_row)
                if existing.request_hash != request_hash:
                    raise AdmissionConflict("operation key was reused with a different request hash")
                if existing.scope != scope or existing.fence != int(fence):
                    raise DuplicateAdmission("an operation may be admitted under only one fence and scope")
                return AdmissionResult(existing, False)

            fence_row = connection.execute("SELECT max_fence FROM scope_fences WHERE scope=?", (scope,)).fetchone()
            max_fence = int(fence_row[0]) if fence_row else -1
            if int(fence) < max_fence:
                raise StaleFence(f"fence {fence} is older than durable scope fence {max_fence}")
            connection.execute(
                "INSERT INTO scope_fences(scope,max_fence) VALUES(?,?) "
                "ON CONFLICT(scope) DO UPDATE SET max_fence=MAX(max_fence,excluded.max_fence)",
                (scope, int(fence)),
            )
            connection.execute(
                "INSERT INTO admissions(operation_key,request_hash,scope,fence,state,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (
                    operation_key,
                    request_hash,
                    scope,
                    int(fence),
                    AdmissionState.ADMITTED_PENDING_FORWARD.value,
                    now,
                    now,
                ),
            )
            record = self._required(connection, operation_key)
            return AdmissionResult(record, True)

    def get_admission(self, operation_key: str) -> AdmissionRecord | None:
        with self._lock:
            row = self._connection.execute("SELECT * FROM admissions WHERE operation_key=?", (operation_key,)).fetchone()
            return self._admission_from_row(row) if row else None

    def mark_forwarded(self, operation_key: str, response_hash: str) -> AdmissionRecord:
        return self._update_admission(
            operation_key,
            state=AdmissionState.FORWARDED,
            backend_status="SUCCESS",
            response_hash=response_hash,
        )

    def get_response(self, operation_key: str) -> bytes | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT response_hex FROM backend_responses WHERE operation_key=?", (operation_key,)
            ).fetchone()
            return bytes.fromhex(row[0]) if row else None

    def save_receipt(self, receipt: ExecutionReceipt, *, response: bytes | None = None) -> AdmissionRecord:
        if response is not None and sha256_hex(response) != receipt.response_hash:
            raise AdmissionConflict("backend response does not match the signed receipt")
        now = float(self._clock())
        with self._transaction() as connection:
            existing = self._required(connection, receipt.operation_key)
            if existing.request_hash != receipt.request_hash or existing.fence != receipt.fence:
                raise AdmissionConflict("receipt does not match the durable admission")
            if existing.receipt is not None and existing.receipt.to_dict() != receipt.to_dict():
                raise AdmissionConflict("a durable receipt cannot be replaced")
            if response is not None:
                connection.execute(
                    "INSERT INTO backend_responses(operation_key,response_hex) VALUES(?,?) "
                    "ON CONFLICT(operation_key) DO NOTHING", (receipt.operation_key, response.hex())
                )
            connection.execute(
                "UPDATE admissions SET state=?,backend_status=?,response_hash=?,receipt_json=?,updated_at=? "
                "WHERE operation_key=?",
                (
                    AdmissionState.RECEIPTED.value,
                    receipt.backend_status,
                    receipt.response_hash,
                    canonical_json(receipt.to_dict()),
                    now,
                    receipt.operation_key,
                ),
            )
            return self._required(connection, receipt.operation_key)

    def mark_uncertain(self, operation_key: str, backend_status: str = "UNCERTAIN") -> AdmissionRecord:
        return self._update_admission(
            operation_key,
            state=AdmissionState.UNCERTAIN,
            backend_status=backend_status,
        )

    def pending_admissions(self) -> tuple[AdmissionRecord, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM admissions WHERE state IN (?,?) ORDER BY created_at",
                (AdmissionState.ADMITTED_PENDING_FORWARD.value, AdmissionState.FORWARDED.value),
            ).fetchall()
            return tuple(self._admission_from_row(row) for row in rows)

    def max_fence(self, scope: str) -> int | None:
        with self._lock:
            row = self._connection.execute("SELECT max_fence FROM scope_fences WHERE scope=?", (scope,)).fetchone()
            return int(row[0]) if row else None

    def enqueue_outbox(self, event_type: str, operation_key: str, payload: Mapping[str, Any]) -> str:
        event_id = str(uuid.uuid4())
        with self._transaction() as connection:
            connection.execute(
                "INSERT INTO gateway_outbox(event_id,event_type,operation_key,payload_json,created_at) VALUES(?,?,?,?,?)",
                (event_id, event_type, operation_key, canonical_json(payload), float(self._clock())),
            )
        return event_id

    def pending_outbox(self, limit: int = 100) -> tuple[OutboxRecord, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT event_id,event_type,operation_key,payload_json,created_at "
                "FROM gateway_outbox ORDER BY created_at,event_id LIMIT ?",
                (int(limit),),
            ).fetchall()
        return tuple(OutboxRecord(row[0], row[1], row[2], json.loads(row[3]), float(row[4])) for row in rows)

    def ack_outbox(self, event_id: str) -> None:
        with self._transaction() as connection:
            connection.execute("DELETE FROM gateway_outbox WHERE event_id=?", (event_id,))

    def _update_admission(
        self,
        operation_key: str,
        *,
        state: AdmissionState,
        backend_status: str | None = None,
        response_hash: str | None = None,
    ) -> AdmissionRecord:
        assignments = ["state=?", "updated_at=?"]
        values: list[Any] = [state.value, float(self._clock())]
        if backend_status is not None:
            assignments.append("backend_status=?")
            values.append(backend_status)
        if response_hash is not None:
            assignments.append("response_hash=?")
            values.append(response_hash)
        values.append(operation_key)
        with self._transaction() as connection:
            self._required(connection, operation_key)
            connection.execute(f"UPDATE admissions SET {','.join(assignments)} WHERE operation_key=?", values)
            return self._required(connection, operation_key)

    def _required(self, connection: sqlite3.Connection, operation_key: str) -> AdmissionRecord:
        row = connection.execute("SELECT * FROM admissions WHERE operation_key=?", (operation_key,)).fetchone()
        if row is None:
            raise DurableStoreError("admission does not exist")
        return self._admission_from_row(row)

    @staticmethod
    def _admission_from_row(row: tuple[Any, ...]) -> AdmissionRecord:
        # SQLite SELECT * follows SQLITE_SCHEMA column order.
        receipt = ExecutionReceipt.from_dict(json.loads(row[7])) if row[7] else None
        return AdmissionRecord(
            operation_key=str(row[0]),
            request_hash=str(row[1]),
            scope=str(row[2]),
            fence=int(row[3]),
            state=AdmissionState(str(row[4])),
            backend_status=str(row[5]),
            response_hash=str(row[6]),
            receipt=receipt,
            created_at=float(row[8]),
            updated_at=float(row[9]),
        )

    class _Transaction:
        def __init__(self, store: "SQLiteDurableStore"):
            self.store = store

        def __enter__(self) -> sqlite3.Connection:
            self.store._lock.acquire()
            self.store._connection.execute("BEGIN IMMEDIATE")
            return self.store._connection

        def __exit__(self, exc_type, exc, traceback) -> None:
            try:
                self.store._connection.execute("ROLLBACK" if exc_type else "COMMIT")
            finally:
                self.store._lock.release()

    def _transaction(self) -> "SQLiteDurableStore._Transaction":
        return self._Transaction(self)


class PostgreSQLDurableStore:
    """PostgreSQL implementation of the durable admission/outbox boundary.

    ``connection_factory`` must return a PEP-249 compatible connection (for
    example ``psycopg.connect``).  We keep connection creation injectable so the
    core package never stores database credentials.
    """

    def __init__(
        self,
        connection_factory: Callable[[], Any],
        *,
        clock=time.time,
        serialization_retries: int = 12,
    ):
        self._connection_factory = connection_factory
        self._clock = clock
        self.serialization_retries = int(serialization_retries)
        if self.serialization_retries < 1:
            raise ValueError("serialization_retries must be positive")

    def initialize(self) -> None:
        with self._connection_factory() as connection, connection.cursor() as cursor:
            cursor.execute(POSTGRESQL_SCHEMA)

    def admit(self, operation_key: str, request_hash: str, scope: str, fence: int) -> AdmissionResult:
        if not operation_key or not request_hash or not scope or fence < 0:
            raise ValueError("operation key, request hash, scope, and a non-negative fence are required")
        now = float(self._clock())
        last_error: Exception | None = None
        for attempt in range(self.serialization_retries):
            try:
                with self._connection_factory() as connection, connection.cursor() as cursor:
                    self._serializable(cursor)
                    cursor.execute("SELECT * FROM admissions WHERE operation_key=%s FOR UPDATE", (operation_key,))
                    row = cursor.fetchone()
                    if row:
                        return self._existing_admission(row, request_hash, scope, fence)
                    cursor.execute(
                        "INSERT INTO scope_fences(scope,max_fence) VALUES(%s,%s) ON CONFLICT(scope) DO NOTHING",
                        (scope, int(fence)),
                    )
                    cursor.execute("SELECT max_fence FROM scope_fences WHERE scope=%s FOR UPDATE", (scope,))
                    max_fence = int(cursor.fetchone()[0])
                    if int(fence) < max_fence:
                        raise StaleFence(f"fence {fence} is older than durable scope fence {max_fence}")
                    cursor.execute(
                        "UPDATE scope_fences SET max_fence=GREATEST(max_fence,%s) WHERE scope=%s",
                        (int(fence), scope),
                    )
                    cursor.execute(
                        "INSERT INTO admissions(operation_key,request_hash,scope,fence,state,created_at,updated_at) "
                        "VALUES(%s,%s,%s,%s,%s,%s,%s)",
                        (
                            operation_key,
                            request_hash,
                            scope,
                            int(fence),
                            AdmissionState.ADMITTED_PENDING_FORWARD.value,
                            now,
                            now,
                        ),
                    )
                    cursor.execute("SELECT * FROM admissions WHERE operation_key=%s", (operation_key,))
                    return AdmissionResult(self._admission_from_row(cursor.fetchone()), True)
            except Exception as exc:
                if self._sqlstate(exc) not in {"40001", "40P01", "23505"}:
                    raise
                last_error = exc
                time.sleep(min(0.002 * (2**attempt), 0.1))
        raise DurableStoreError(f"PostgreSQL admission did not serialize after retries: {last_error}")

    def get_admission(self, operation_key: str) -> AdmissionRecord | None:
        with self._connection_factory() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT * FROM admissions WHERE operation_key=%s", (operation_key,))
            row = cursor.fetchone()
            return self._admission_from_row(row) if row else None

    def mark_forwarded(self, operation_key: str, response_hash: str) -> AdmissionRecord:
        return self._update(operation_key, AdmissionState.FORWARDED, "SUCCESS", response_hash)

    def get_response(self, operation_key: str) -> bytes | None:
        with self._connection_factory() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT response_hex FROM backend_responses WHERE operation_key=%s", (operation_key,))
            row = cursor.fetchone()
            return bytes.fromhex(row[0]) if row else None

    def save_receipt(self, receipt: ExecutionReceipt, *, response: bytes | None = None) -> AdmissionRecord:
        if response is not None and sha256_hex(response) != receipt.response_hash:
            raise AdmissionConflict("backend response does not match the signed receipt")
        def persist(cursor: Any) -> None:
            cursor.execute("SELECT request_hash,fence,receipt_json FROM admissions WHERE operation_key=%s FOR UPDATE", (receipt.operation_key,))
            row = cursor.fetchone()
            if not row:
                raise DurableStoreError("admission does not exist")
            if row[0] != receipt.request_hash or int(row[1]) != receipt.fence:
                raise AdmissionConflict("receipt does not match durable admission")
            if row[2]:
                previous = row[2] if isinstance(row[2], dict) else json.loads(row[2])
                if ExecutionReceipt.from_dict(previous).to_dict() != receipt.to_dict():
                    raise AdmissionConflict("a durable receipt cannot be replaced")
            if response is not None:
                cursor.execute(
                    "INSERT INTO backend_responses(operation_key,response_hex) VALUES(%s,%s) "
                    "ON CONFLICT(operation_key) DO NOTHING", (receipt.operation_key, response.hex())
                )
            cursor.execute(
                "UPDATE admissions SET state=%s,backend_status=%s,response_hash=%s,receipt_json=%s::jsonb,updated_at=%s "
                "WHERE operation_key=%s",
                (AdmissionState.RECEIPTED.value, receipt.backend_status, receipt.response_hash, canonical_json(receipt.to_dict()), float(self._clock()), receipt.operation_key),
            )
        self._run_serializable(persist, "receipt persistence")
        result = self.get_admission(receipt.operation_key)
        assert result is not None
        return result

    def mark_uncertain(self, operation_key: str, backend_status: str = "UNCERTAIN") -> AdmissionRecord:
        return self._update(operation_key, AdmissionState.UNCERTAIN, backend_status, None)

    def pending_admissions(self) -> tuple[AdmissionRecord, ...]:
        with self._connection_factory() as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT * FROM admissions WHERE state IN (%s,%s) ORDER BY created_at",
                (AdmissionState.ADMITTED_PENDING_FORWARD.value, AdmissionState.FORWARDED.value),
            )
            return tuple(self._admission_from_row(row) for row in cursor.fetchall())

    def enqueue_outbox(self, event_type: str, operation_key: str, payload: Mapping[str, Any]) -> str:
        event_id = str(uuid.uuid4())
        def enqueue(cursor: Any) -> None:
            cursor.execute(
                "INSERT INTO gateway_outbox(event_id,event_type,operation_key,payload_json,created_at) VALUES(%s,%s,%s,%s::jsonb,%s)",
                (event_id, event_type, operation_key, canonical_json(payload), float(self._clock())),
            )
        self._run_serializable(enqueue, "outbox enqueue")
        return event_id

    def pending_outbox(self, limit: int = 100) -> tuple[OutboxRecord, ...]:
        with self._connection_factory() as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT event_id,event_type,operation_key,payload_json,created_at FROM gateway_outbox "
                "ORDER BY created_at,event_id LIMIT %s",
                (int(limit),),
            )
            rows = cursor.fetchall()
        return tuple(
            OutboxRecord(str(row[0]), row[1], row[2], row[3] if isinstance(row[3], dict) else json.loads(row[3]), float(row[4]))
            for row in rows
        )

    def ack_outbox(self, event_id: str) -> None:
        def acknowledge(cursor: Any) -> None:
            cursor.execute("DELETE FROM gateway_outbox WHERE event_id=%s", (event_id,))
        self._run_serializable(acknowledge, "outbox acknowledgement")

    def _update(
        self,
        operation_key: str,
        state: AdmissionState,
        backend_status: str | None,
        response_hash: str | None,
    ) -> AdmissionRecord:
        def update(cursor: Any) -> None:
            cursor.execute(
                "UPDATE admissions SET state=%s,backend_status=COALESCE(%s,backend_status),"
                "response_hash=COALESCE(%s,response_hash),updated_at=%s WHERE operation_key=%s",
                (state.value, backend_status, response_hash, float(self._clock()), operation_key),
            )
            if cursor.rowcount != 1:
                raise DurableStoreError("admission does not exist")
        self._run_serializable(update, f"admission transition to {state.value}")
        result = self.get_admission(operation_key)
        assert result is not None
        return result

    def _run_serializable(self, operation: Callable[[Any], Any], description: str) -> Any:
        last_error: Exception | None = None
        for attempt in range(self.serialization_retries):
            try:
                with self._connection_factory() as connection, connection.cursor() as cursor:
                    self._serializable(cursor)
                    result = operation(cursor)
                return result
            except Exception as exc:
                if self._sqlstate(exc) not in {"40001", "40P01"}:
                    raise
                last_error = exc
                time.sleep(min(0.002 * (2**attempt), 0.1))
        raise DurableStoreError(
            f"PostgreSQL {description} did not serialize after retries: {last_error}"
        )

    @staticmethod
    def _admission_from_row(row: tuple[Any, ...]) -> AdmissionRecord:
        receipt_value = row[7]
        if receipt_value and not isinstance(receipt_value, dict):
            receipt_value = json.loads(receipt_value)
        return AdmissionRecord(
            operation_key=str(row[0]),
            request_hash=str(row[1]),
            scope=str(row[2]),
            fence=int(row[3]),
            state=AdmissionState(str(row[4])),
            backend_status=str(row[5]),
            response_hash=str(row[6]),
            receipt=ExecutionReceipt.from_dict(receipt_value) if receipt_value else None,
            created_at=float(row[8]),
            updated_at=float(row[9]),
        )

    @classmethod
    def _existing_admission(
        cls,
        row: tuple[Any, ...],
        request_hash: str,
        scope: str,
        fence: int,
    ) -> AdmissionResult:
        existing = cls._admission_from_row(row)
        if existing.request_hash != request_hash:
            raise AdmissionConflict("operation key was reused with a different request hash")
        if existing.scope != scope or existing.fence != int(fence):
            raise DuplicateAdmission("an operation may be admitted under only one fence and scope")
        return AdmissionResult(existing, False)

    @staticmethod
    def _serializable(cursor: Any) -> None:
        cursor.execute("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")

    @staticmethod
    def _sqlstate(exc: Exception) -> str:
        value: BaseException | None = exc
        while value is not None:
            state = getattr(value, "sqlstate", None) or getattr(value, "pgcode", None)
            if state:
                return str(state)
            value = value.__cause__ or value.__context__
        return ""
