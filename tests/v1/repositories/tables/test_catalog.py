"""The catalog identity on SQLite and Postgres: none until enrolled, written once, kept."""

from __future__ import annotations

import sqlalchemy as sa

from tests.v1.repositories.tables import conftest as table_fixtures
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

engine, uow = table_fixtures.engine, table_fixtures.uow


def test_a_store_has_no_identity_until_it_is_enrolled(uow: SqlTraustUnitOfWork) -> None:
    assert uow.catalog.identity() is None


def test_enrolling_writes_the_identity_once_and_keeps_it(uow: SqlTraustUnitOfWork) -> None:
    first = uow.catalog.enroll()

    assert uow.catalog.enroll() == first
    assert uow.catalog.identity() == first


def test_an_enrolled_store_is_enrolled_again_without_a_write(
    uow: SqlTraustUnitOfWork, engine: sa.Engine
) -> None:
    """A read-only role opens an enrolled store: enrolling it again only reads."""
    first = uow.catalog.enroll()
    issued: list[str] = []

    def record(_conn: object, _cursor: object, sql: str, *_: object) -> None:
        issued.append(sql)

    sa.event.listen(engine, "before_cursor_execute", record)
    try:
        assert uow.catalog.enroll() == first
    finally:
        sa.event.remove(engine, "before_cursor_execute", record)
    assert issued and not any(sql.lstrip().upper().startswith("INSERT") for sql in issued)


def test_a_store_on_a_pooled_engine_reads_apart(uow: SqlTraustUnitOfWork) -> None:
    assert uow.catalog.reads_apart()
    assert not uow.catalog.shared_transaction_open()


def test_an_in_memory_store_shares_its_connection_and_says_when_it_is_busy() -> None:
    from traust_core.v1.repositories import create_database_engine

    with SqlTraustUnitOfWork(create_database_engine("sqlite://")) as memory:
        assert not memory.catalog.reads_apart()
        assert not memory.catalog.shared_transaction_open()  # nothing begun yet
        memory.connection.exec_driver_sql("CREATE TABLE pending (x INTEGER)")
        memory.connection.exec_driver_sql("INSERT INTO pending VALUES (1)")
        assert memory.catalog.shared_transaction_open()
