"""PostgreSQL pool lifecycle and chained audit writer."""

import psycopg
from psycopg.pq import TransactionStatus
from psycopg_pool import ConnectionPool

from app.audit.errors import CONFIRMED_ROLLBACK, INDETERMINATE, AuditWriteError
from app.audit.hashing import CONTENT_FIELDS, GENESIS_HASH, chain_hash
from app.audit.validation import validate_record


_LOCK = "SELECT pg_advisory_xact_lock(42)"
_LAST_HASH = "SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1"

_INSERT = (
    "INSERT INTO audit_log (ts, request_id, username, resource, action, "
    "verdict, stage, reason, latency_ms, prev_hash, hash) "
    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id"
)

_DEFINITIVE_ABORT = (
    psycopg.IntegrityError,
    psycopg.errors.TransactionRollback,
    psycopg.errors.SerializationFailure,
    psycopg.errors.DeadlockDetected,
    psycopg.errors.ReadOnlySqlTransaction,
)

_CONNECTION_LEVEL = (psycopg.OperationalError, psycopg.InterfaceError)

_pool: ConnectionPool | None = None


def open_pool(
    *,
    host: str,
    port: int,
    dbname: str,
    user: str,
    password: str,
    min_size: int = 1,
    max_size: int = 10,
    timeout_seconds: float = 2.0,
) -> None:
    global _pool

    if _pool is not None:
        raise RuntimeError("audit pool is already open")

    try:
        _pool = ConnectionPool(
            "",
            kwargs={
                "host": host,
                "port": port,
                "dbname": dbname,
                "user": user,
                "password": password,
                "autocommit": False,
            },
            min_size=min_size,
            max_size=max_size,
            timeout=timeout_seconds,
            open=True,
        )
    except Exception:
        _pool = None
        raise RuntimeError("audit pool could not be opened") from None


def close_pool() -> None:
    global _pool

    pool, _pool = _pool, None

    if pool is not None:
        pool.close()


def write_audit(record_fields: dict) -> int:
    validate_record(record_fields)

    pool = _pool
    if pool is None:
        raise AuditWriteError(CONFIRMED_ROLLBACK, "PoolNotInitialized")

    try:
        conn = pool.getconn()
    except Exception as exc:
        raise _classify(exc, False) from None

    commit_issued = False
    discard = False

    try:
        with conn.cursor() as cur:
            cur.execute(_LOCK)
            cur.execute(_LAST_HASH)

            row = cur.fetchone()
            prev_hash = GENESIS_HASH if row is None else row[0]

            values = tuple(record_fields[name] for name in CONTENT_FIELDS)
            record_hash = chain_hash(prev_hash, record_fields)

            cur.execute(_INSERT, values + (prev_hash, record_hash))
            row_id = cur.fetchone()[0]

        state = conn.info.transaction_status

        if state is not TransactionStatus.INTRANS:
            if state is TransactionStatus.INERROR:
                try:
                    conn.rollback()
                except Exception:
                    discard = True
                label = "TransactionInError"
            else:
                discard = True
                label = "UnexpectedTransactionState"

            raise AuditWriteError(CONFIRMED_ROLLBACK, label)

        commit_issued = True
        conn.commit()

        return row_id

    except AuditWriteError:
        raise

    except Exception as exc:
        error = _classify(exc, commit_issued)
        discard = _must_discard(exc, error, commit_issued)
        raise error from None

    finally:
        _release(pool, conn, discard)


def _classify(exc: Exception, commit_issued: bool) -> AuditWriteError:
    label = type(exc).__name__

    if not commit_issued:
        return AuditWriteError(CONFIRMED_ROLLBACK, label)

    sqlstate = getattr(exc, "sqlstate", None)

    if sqlstate == "40003" or isinstance(
        exc, psycopg.errors.StatementCompletionUnknown
    ):
        return AuditWriteError(INDETERMINATE, label)

    if isinstance(exc, _DEFINITIVE_ABORT):
        return AuditWriteError(CONFIRMED_ROLLBACK, label)

    if sqlstate and (
        sqlstate.startswith("23")
        or (sqlstate.startswith("40") and sqlstate != "40003")
        or sqlstate == "25006"
    ):
        return AuditWriteError(CONFIRMED_ROLLBACK, label)

    return AuditWriteError(INDETERMINATE, label)


def _must_discard(
    exc: Exception,
    error: AuditWriteError,
    commit_issued: bool,
) -> bool:
    return (
        error.outcome == INDETERMINATE
        or (not commit_issued and isinstance(exc, _CONNECTION_LEVEL))
    )


def _release(pool, conn, discard: bool) -> None:
    if discard:
        try:
            conn.close()
        except Exception:
            pass

    try:
        pool.putconn(conn)
    except Exception:
        try:
            conn.close()
        except Exception:
            pass