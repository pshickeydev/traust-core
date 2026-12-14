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


def test_only_an_in_memory_store_shares_its_connection(tmp_path: object) -> None:
    from traust_core.v1.repositories import create_database_engine

    with SqlTraustUnitOfWork(create_database_engine("sqlite://")) as memory:
        assert not memory.catalog.reads_apart()
    with SqlTraustUnitOfWork(create_database_engine(f"sqlite:///{tmp_path}/t.db")) as file:
        assert file.catalog.reads_apart()
