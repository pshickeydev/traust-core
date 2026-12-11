"""The catalog identity on SQLite and Postgres: none until enrolled, written once, kept."""

from __future__ import annotations

from tests.v1.repositories.tables import conftest as table_fixtures
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

engine, uow = table_fixtures.engine, table_fixtures.uow


def test_a_store_has_no_identity_until_it_is_enrolled(uow: SqlTraustUnitOfWork) -> None:
    assert uow.catalog.identity() is None


def test_enrolling_writes_the_identity_once_and_keeps_it(uow: SqlTraustUnitOfWork) -> None:
    first = uow.catalog.enroll()

    assert uow.catalog.enroll() == first
    assert uow.catalog.identity() == first
