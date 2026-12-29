"""Tests for the chained audit writer"""

import traceback
from types import SimpleNamespace

import psycopg
import pytest
from psycopg.pq import TransactionStatus
from psycopg_pool import PoolTimeout

from app.audit import writer
from app.audit.errors import CONFIRMED_ROLLBACK, INDETERMINATE, AuditWriteError
from app.audit.hashing import GENESIS_HASH, chain_hash


REQUEST_ID = "3f2a9c1d4e5b6a7f8c9d0e1f2a3b4c5d"
PASSWORD = "lab-secret-password"
HOST = "postgres.internal"

RECORD = {
    "ts": "2026-12-18T10:15:30.123456Z",
    "request_id": REQUEST_ID,
    "username": "alice",
    "resource": "service-a",
    "action": "read",
    "verdict": "ALLOW",
    "stage": "policy",
    "reason": "granted by role permission",
    "latency_ms": 12,
}

AMBIGUOUS_ERRORS = [
    psycopg.errors.TransactionResolutionUnknown("unknown"),
    psycopg.errors.ConnectionFailure("connection failure"),
    psycopg.OperationalError("connection lost"),
    psycopg.InterfaceError("connection closed"),
    psycopg.errors.QueryCanceled("query cancelled"),
    psycopg.errors.StatementCompletionUnknown("completion unknown"),
]

ABORT_ERRORS = [
    psycopg.IntegrityError("constraint violation"),
    psycopg.errors.TransactionRollback("transaction rollback"),
    psycopg.errors.SerializationFailure("serialization failure"),
    psycopg.errors.DeadlockDetected("deadlock"),
    psycopg.errors.ReadOnlySqlTransaction("read only"),
]


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.result = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=None):
        conn = self.conn
        conn.statements.append((sql, params))

        if "pg_advisory_xact_lock" in sql:
            stage = "lock"
        elif sql.startswith("SELECT hash"):
            stage = "select"
        else:
            stage = "insert"

        if conn.fail_at == stage:
            raise conn.error

        if stage == "select":
            self.result = None if conn.last_hash is None else (conn.last_hash,)
        elif stage == "insert":
            self.result = (conn.row_id,)

    def fetchone(self):
        return self.result


class FakeConnection:
    def __init__(
        self,
        *,
        status=TransactionStatus.INTRANS,
        last_hash=None,
        row_id=7,
        fail_at=None,
        error=None,
        rollback_error=None,
    ):
        self.info = SimpleNamespace(transaction_status=status)
        self.last_hash = last_hash
        self.row_id = row_id
        self.fail_at = fail_at
        self.error = error
        self.rollback_error = rollback_error
        self.statements = []
        self.commit_calls = 0
        self.rollback_calls = 0
        self.close_calls = 0

    def cursor(self):
        return FakeCursor(self)

    def commit(self):
        self.commit_calls += 1
        if self.fail_at == "commit":
            raise self.error

    def rollback(self):
        self.rollback_calls += 1
        if self.rollback_error:
            raise self.rollback_error

    def close(self):
        self.close_calls += 1


class FakePool:
    def __init__(self, conn=None, error=None):
        self.conn = conn
        self.error = error
        self.getconn_calls = 0
        self.putconn_calls = []

    def getconn(self):
        self.getconn_calls += 1
        if self.error:
            raise self.error
        return self.conn

    def putconn(self, conn):
        self.putconn_calls.append(conn)


def write(pool, monkeypatch, record=RECORD):
    monkeypatch.setattr(writer, "_pool", pool)
    return writer.write_audit(record)


def expect_error(pool, monkeypatch, outcome, record=RECORD):
    with pytest.raises(AuditWriteError) as excinfo:
        write(pool, monkeypatch, record)

    assert excinfo.value.outcome == outcome
    return excinfo.value


def failing_putconn(pool, error):
    attempts = []

    def putconn(conn):
        attempts.append(conn)
        raise error

    pool.putconn = putconn
    return attempts


def test_successful_write_and_single_commit(monkeypatch):
    conn = FakeConnection(row_id=42)
    pool = FakePool(conn)

    assert write(pool, monkeypatch) == 42
    assert conn.commit_calls == 1
    assert conn.rollback_calls == 0
    assert conn.close_calls == 0
    assert pool.getconn_calls == 1
    assert pool.putconn_calls == [conn]


@pytest.mark.parametrize(
    "previous",
    [None, "b" * 64],
)
def test_hash_chain_and_statement_order(monkeypatch, previous):
    conn = FakeConnection(last_hash=previous)
    write(FakePool(conn), monkeypatch)

    statements = conn.statements
    expected_previous = GENESIS_HASH if previous is None else previous

    assert statements[0][0] == "SELECT pg_advisory_xact_lock(42)"
    assert statements[1][0] == "SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1"
    assert statements[2][0].startswith("INSERT INTO audit_log")
    assert [len(statements)] == [3]

    params = statements[2][1]
    assert params[:9] == tuple(RECORD[field] for field in (
        "ts", "request_id", "username", "resource", "action",
        "verdict", "stage", "reason", "latency_ms",
    ))
    assert params[-2] == expected_previous
    assert params[-1] == chain_hash(expected_previous, RECORD)


def test_inerror_rolls_back_without_commit(monkeypatch):
    conn = FakeConnection(status=TransactionStatus.INERROR)
    error = expect_error(FakePool(conn), monkeypatch, CONFIRMED_ROLLBACK)

    assert error.failure_class == "TransactionInError"
    assert conn.commit_calls == 0
    assert conn.rollback_calls == 1
    assert conn.close_calls == 0


def test_failed_rollback_discards_connection(monkeypatch):
    conn = FakeConnection(
        status=TransactionStatus.INERROR,
        rollback_error=psycopg.OperationalError("connection broken"),
    )

    expect_error(FakePool(conn), monkeypatch, CONFIRMED_ROLLBACK)

    assert conn.commit_calls == 0
    assert conn.close_calls == 1


@pytest.mark.parametrize(
    "status",
    [TransactionStatus.IDLE, TransactionStatus.ACTIVE, TransactionStatus.UNKNOWN],
)
def test_unexpected_transaction_state(monkeypatch, status):
    conn = FakeConnection(status=status)
    error = expect_error(FakePool(conn), monkeypatch, CONFIRMED_ROLLBACK)

    assert error.failure_class == "UnexpectedTransactionState"
    assert conn.commit_calls == 0
    assert conn.close_calls == 1


@pytest.mark.parametrize("error", AMBIGUOUS_ERRORS)
def test_ambiguous_commit_discards_connection(monkeypatch, error):
    conn = FakeConnection(fail_at="commit", error=error)
    result = expect_error(FakePool(conn), monkeypatch, INDETERMINATE)

    assert result.failure_class == type(error).__name__
    assert conn.commit_calls == 1
    assert conn.close_calls == 1


@pytest.mark.parametrize("error", ABORT_ERRORS)
def test_definitive_commit_failure(monkeypatch, error):
    conn = FakeConnection(fail_at="commit", error=error)
    expect_error(FakePool(conn), monkeypatch, CONFIRMED_ROLLBACK)

    assert conn.commit_calls == 1
    assert conn.close_calls == 0


def test_statement_completion_unknown_is_indeterminate(monkeypatch):
    error = psycopg.errors.StatementCompletionUnknown("unknown")
    assert error.sqlstate == "40003"

    conn = FakeConnection(fail_at="commit", error=error)
    result = expect_error(FakePool(conn), monkeypatch, INDETERMINATE)

    assert result.failure_class == "StatementCompletionUnknown"
    assert conn.close_calls == 1

@pytest.mark.parametrize("stage", ["lock", "select", "insert"])
def test_connection_failure_before_commit(monkeypatch, stage):
    conn = FakeConnection(
        fail_at=stage,
        error=psycopg.OperationalError("connection lost"),
    )

    expect_error(FakePool(conn), monkeypatch, CONFIRMED_ROLLBACK)

    assert conn.commit_calls == 0
    assert conn.close_calls == 1


def test_statement_failure_keeps_healthy_connection(monkeypatch):
    conn = FakeConnection(
        fail_at="insert",
        error=psycopg.IntegrityError("constraint"),
    )
    pool = FakePool(conn)

    expect_error(pool, monkeypatch, CONFIRMED_ROLLBACK)

    assert conn.commit_calls == 0
    assert conn.close_calls == 0
    assert pool.putconn_calls == [conn]


def test_pool_acquisition_failure(monkeypatch):
    pool = FakePool(error=PoolTimeout("pool timeout"))
    expect_error(pool, monkeypatch, CONFIRMED_ROLLBACK)

    assert pool.getconn_calls == 1
    assert pool.putconn_calls == []


def test_missing_pool(monkeypatch):
    error = expect_error(None, monkeypatch, CONFIRMED_ROLLBACK)
    assert error.failure_class == "PoolNotInitialized"


def test_validation_failure_does_not_acquire_connection(monkeypatch):
    pool = FakePool(FakeConnection())

    expect_error(
        pool,
        monkeypatch,
        CONFIRMED_ROLLBACK,
        dict(RECORD, latency_ms=-1),
    )

    assert pool.getconn_calls == 0
    assert pool.putconn_calls == []


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"fail_at": "insert", "error": psycopg.IntegrityError("constraint")},
        {"fail_at": "insert", "error": psycopg.OperationalError("lost")},
        {"fail_at": "commit", "error": psycopg.IntegrityError("abort")},
        {
            "fail_at": "commit",
            "error": psycopg.errors.TransactionResolutionUnknown("unknown"),
        },
        {"status": TransactionStatus.INERROR},
        {"status": TransactionStatus.IDLE},
    ],
)
def test_connection_released_once(monkeypatch, kwargs):
    conn = FakeConnection(**kwargs)
    pool = FakePool(conn)

    try:
        write(pool, monkeypatch)
    except AuditWriteError:
        pass

    assert pool.getconn_calls == 1
    assert pool.putconn_calls == [conn]


def test_putconn_failure_closes_connection(monkeypatch):
    conn = FakeConnection(
        fail_at="commit",
        error=psycopg.IntegrityError("abort"),
    )
    pool = FakePool(conn)
    attempts = failing_putconn(pool, psycopg.OperationalError("putconn failed"))

    result = expect_error(pool, monkeypatch, CONFIRMED_ROLLBACK)

    assert result.failure_class == "IntegrityError"
    assert len(attempts) == 1
    assert conn.close_calls == 1


def test_putconn_failure_after_discard(monkeypatch):
    conn = FakeConnection(
        fail_at="commit",
        error=psycopg.errors.TransactionResolutionUnknown("unknown"),
    )
    pool = FakePool(conn)
    attempts = failing_putconn(pool, psycopg.OperationalError("putconn failed"))

    result = expect_error(pool, monkeypatch, INDETERMINATE)

    assert result.failure_class == "TransactionResolutionUnknown"
    assert len(attempts) == 1
    assert conn.close_calls >= 1


def test_cleanup_failure_preserves_original_error(monkeypatch):
    conn = FakeConnection(
        fail_at="commit",
        error=psycopg.errors.TransactionResolutionUnknown("unknown"),
    )

    def broken_close():
        raise psycopg.OperationalError("close failed")

    conn.close = broken_close
    pool = FakePool(conn)
    failing_putconn(pool, psycopg.OperationalError("putconn failed"))

    result = expect_error(pool, monkeypatch, INDETERMINATE)

    assert result.failure_class == "TransactionResolutionUnknown"
    assert str(result) == (
        "audit write failed: indeterminate (TransactionResolutionUnknown)"
    )


def test_cleanup_errors_do_not_expose_sensitive_details(monkeypatch):
    detail = f"host={HOST} password={PASSWORD} user=alice request_id={REQUEST_ID}"
    conn = FakeConnection(
        fail_at="commit",
        error=psycopg.IntegrityError("abort"),
    )

    def broken_close():
        raise psycopg.OperationalError(f"close failed {detail}")

    conn.close = broken_close
    pool = FakePool(conn)
    failing_putconn(pool, psycopg.OperationalError(f"putconn failed {detail}"))

    with pytest.raises(AuditWriteError) as excinfo:
        write(pool, monkeypatch)

    exc = excinfo.value
    rendered = "".join(
        traceback.format_exception(type(exc), exc, exc.__traceback__)
    )
    rendered += f"{exc!r} {exc.args}"

    for secret in (PASSWORD, HOST, REQUEST_ID, "alice"):
        assert secret not in rendered

    assert "putconn failed" not in rendered
    assert "close failed" not in rendered
    assert exc.__cause__ is None
    assert exc.__suppress_context__ is True


@pytest.mark.parametrize(
    "kwargs,outcome",
    [
        ({"fail_at": "insert", "error": psycopg.OperationalError("lost")}, CONFIRMED_ROLLBACK),
        ({"fail_at": "commit", "error": psycopg.errors.TransactionResolutionUnknown("unknown")}, INDETERMINATE),
        ({"fail_at": "commit", "error": psycopg.IntegrityError("abort")}, CONFIRMED_ROLLBACK),
        ({"status": TransactionStatus.INERROR}, CONFIRMED_ROLLBACK),
    ],
)
def test_failed_write_is_not_retried(monkeypatch, kwargs, outcome):
    conn = FakeConnection(**kwargs)
    pool = FakePool(conn)

    expect_error(pool, monkeypatch, outcome)

    assert pool.getconn_calls == 1
    assert conn.commit_calls <= 1
    assert len(conn.statements) <= 3


class RecordingPool:
    def __init__(self, conninfo="", **kwargs):
        self.conninfo = conninfo
        self.kwargs = kwargs
        self.close_calls = 0

    def close(self):
        self.close_calls += 1


@pytest.fixture
def recording_pool(monkeypatch):
    monkeypatch.setattr(writer, "_pool", None)
    monkeypatch.setattr(writer, "ConnectionPool", RecordingPool)


def open_test_pool(**overrides):
    params = {
        "host": HOST,
        "port": 5432,
        "dbname": "ztx",
        "user": "pep_writer",
        "password": PASSWORD,
    }
    params.update(overrides)
    writer.open_pool(**params)


def test_pool_configuration(recording_pool):
    open_test_pool()
    pool = writer._pool

    assert pool.conninfo == ""
    assert pool.kwargs["kwargs"]["autocommit"] is False
    assert pool.kwargs["kwargs"]["user"] == "pep_writer"
    assert pool.kwargs["kwargs"]["password"] == PASSWORD
    assert pool.kwargs["open"] is True
    assert pool.kwargs["min_size"] == 1
    assert pool.kwargs["max_size"] == 10
    assert pool.kwargs["timeout"] == 2.0


def test_pool_custom_settings(recording_pool):
    open_test_pool(min_size=2, max_size=4, timeout_seconds=1.5)
    assert writer._pool.kwargs["min_size"] == 2
    assert writer._pool.kwargs["max_size"] == 4
    assert writer._pool.kwargs["timeout"] == 1.5


def test_open_pool_twice_raises(recording_pool):
    open_test_pool()

    with pytest.raises(RuntimeError):
        open_test_pool()


def test_close_pool_is_idempotent(recording_pool):
    open_test_pool()
    pool = writer._pool

    writer.close_pool()
    writer.close_pool()

    assert pool.close_calls == 1
    assert writer._pool is None


def test_open_pool_failure_hides_connection_details(monkeypatch):
    monkeypatch.setattr(writer, "_pool", None)

    class FailingPool:
        def __init__(self, *args, **kwargs):
            raise psycopg.OperationalError(
                f"host={HOST} password={PASSWORD}"
            )

    monkeypatch.setattr(writer, "ConnectionPool", FailingPool)

    with pytest.raises(RuntimeError) as excinfo:
        open_test_pool()

    rendered = "".join(
        traceback.format_exception(type(excinfo.value), excinfo.value, excinfo.value.__traceback__)
    )

    assert PASSWORD not in rendered
    assert HOST not in rendered
    assert writer._pool is None


def test_public_interface_is_importable():
    from app.audit import AuditWriteError as Exported
    from app.audit import close_pool, open_pool, write_audit

    assert Exported is AuditWriteError
    assert write_audit is writer.write_audit
    assert open_pool is writer.open_pool
    assert close_pool is writer.close_pool